using ClothesShopAPI;
using ClothesShopAPI.Models;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json.Serialization;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.ReferenceHandler = ReferenceHandler.IgnoreCycles;
});

builder.Services.AddDbContext<ClothesShopDBContext>();

var validation = new TokenValidationParameters
{
    ValidateIssuer = true,
    ValidIssuer = AuthOptions.ISSUER,

    ValidateAudience = true,
    ValidAudience = AuthOptions.AUDIENCE,

    ValidateIssuerSigningKey = true,
    IssuerSigningKey = AuthOptions.GetSymmetricSecurityKey(),

    ValidateLifetime = true,
    ClockSkew = TimeSpan.Zero,

    NameClaimType = "name",
    RoleClaimType = "role"
};

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.TokenValidationParameters = validation;
    });

builder.Services.AddAuthorization();

var hasher = new PasswordHasher<User>();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/api/auth/login", async (ClothesShopDBContext context, AuthRequest request) =>
{
    User? user = await context.Users
        .Include(u => u.Role)
        .FirstOrDefaultAsync(u => u.Login == request.Login);

    if (user == null || string.IsNullOrWhiteSpace(request.Password))
        return Results.Challenge(); 

    var result = hasher.VerifyHashedPassword(user, user.PasswordHash, request.Password);
    if (result == PasswordVerificationResult.Failed)
        return Results.Challenge();

    return Results.Ok(new
    {
        access_token = CreateToken(user),
        token_type = "Bearer"
    });
}).AllowAnonymous();

app.MapPost("/api/register", async (ClothesShopDBContext context, RegisterRequest request) =>
{
    if (await context.Users.AnyAsync(u => u.Login == request.Login))
        return Results.Conflict(new { Message = "Пользователь с таким логином уже существует" });

    var user = new User
    {
        Adress = request.Adress,
        Login = request.Login,
        Phone = request.Phone,
        RoleId = 1
    };
    user.PasswordHash = hasher.HashPassword(user, request.Password);

    context.Users.Add(user);
    await context.SaveChangesAsync();

    return Results.Created($"/api/users/{user.Id}", new { user.Id, user.Login });
}).AllowAnonymous();

app.MapGet("/api/clothes", async (ClothesShopDBContext context, string? text) =>
{
    var query = context.Clothes.AsNoTracking()
        .Include(c => c.TypeNavigation)
        .AsQueryable();

    if (!string.IsNullOrWhiteSpace(text))
        query = query.Where(c => c.Name.Contains(text));

    var clothes = await query
        .Select(c => new ClothesDto(
            c.Id,
            c.Name,
            c.Description,
            c.Price,
            c.TypeNavigation != null ? c.TypeNavigation.Name : "Без типа",
            c.PurchaseAmount,
            c.IsAvailiable))
        .ToListAsync();

    return Results.Ok(clothes);
});

app.MapPost("/api/orders", async (ClaimsPrincipal user, ClothesShopDBContext context,
    List<NewOrderItem> items) =>
{
    if (!int.TryParse(user.FindFirst("sub")?.Value, out int userId))
        return Results.Unauthorized();

    if (items == null || items.Count == 0)
        return Results.BadRequest(new { Message = "Список товаров не может быть пустым" });
    if (items.Any(i => i.Quantity <= 0))
        return Results.BadRequest(new { Message = "Количество должно быть больше 0" });

    var order = new Order
    {
        CreatedAt = DateTime.UtcNow,
        Status = 1, 
        UserId = userId
    };
    context.Orders.Add(order);

    foreach (var item in items)
    {
        var tovar = await context.Tovars
            .Include(t => t.ClothesNavigation)
            .FirstOrDefaultAsync(t => t.Id == item.TovarId);

        if (tovar == null)
            return Results.BadRequest(new { Message = $"Товар {item.TovarId} не найден" });
        if (!tovar.ClothesNavigation.IsAvailiable)
            return Results.BadRequest(new { Message = $"Товар {item.TovarId} снят с продажи" });
        if (tovar.AmountAvailiable < item.Quantity)
            return Results.BadRequest(new { Message = $"Недостаточно товара {item.TovarId} на складе" });

        tovar.AmountAvailiable -= item.Quantity;
        tovar.ClothesNavigation.PurchaseAmount += item.Quantity;

        context.TovarOrders.Add(new TovarOrder
        {
            Order = order,
            TovarId = item.TovarId,
            Amount = item.Quantity
        });
    }

    await context.SaveChangesAsync();
    return Results.Ok(new { Message = "Заказ успешно создан", OrderId = order.Id });
}).RequireAuthorization();

app.MapGet("/api/orders/status/{status:int}", async (ClaimsPrincipal user,
    ClothesShopDBContext context, int status) =>
{
    if (!await context.Statuses.AnyAsync(s => s.Id == status))
        return Results.BadRequest(new { Message = "Такого статуса не существует" });

    int.TryParse(user.FindFirst("sub")?.Value, out int userId);

    var query = context.Orders.AsNoTracking()
        .Include(o => o.StatusNavigation)
        .Include(o => o.TovarOrders).ThenInclude(to => to.Tovar).ThenInclude(t => t.ClothesNavigation)
        .Include(o => o.TovarOrders).ThenInclude(to => to.Tovar).ThenInclude(t => t.SizeNavigation)
        .Where(o => o.Status == status);

    if (!user.IsInRole("manager"))
        query = query.Where(o => o.UserId == userId);

    var orders = await query.ToListAsync();

    return Results.Ok(orders.Select(o => new
    {
        order = new OrderDisplay(o.Id, o.CreatedAt, o.StatusNavigation.Name),
        items = o.TovarOrders.Select(to => new OrderItemDto(
            to.Tovar.ClothesNavigation.Name,
            to.Tovar.SizeNavigation.SizeStr,
            to.Amount)).ToList()
    }));
}).RequireAuthorization();

app.MapGet("/api/orders/customer/{customerId:int}", async (ClaimsPrincipal user,
    ClothesShopDBContext context, int customerId) =>
{
    if (!int.TryParse(user.FindFirst("sub")?.Value, out int currentUserId))
        return Results.Unauthorized();

    if (!user.IsInRole("manager") && currentUserId != customerId)
        return Results.Forbid(); 

    var orders = await context.Orders.AsNoTracking()
        .Include(o => o.StatusNavigation)
        .Include(o => o.TovarOrders).ThenInclude(to => to.Tovar).ThenInclude(t => t.ClothesNavigation)
        .Include(o => o.TovarOrders).ThenInclude(to => to.Tovar).ThenInclude(t => t.SizeNavigation)
        .Where(o => o.UserId == customerId)
        .ToListAsync();

    return Results.Ok(orders.Select(o => new
    {
        order = new OrderDisplay(o.Id, o.CreatedAt, o.StatusNavigation.Name),
        items = o.TovarOrders.Select(to => new OrderItemDto(
            to.Tovar.ClothesNavigation.Name,
            to.Tovar.SizeNavigation.SizeStr,
            to.Amount)).ToList()
    }));
}).RequireAuthorization();

app.MapPatch("/api/orders/{id}", async (ClothesShopDBContext context, int id, IntRequest request) =>
{
    var order = await context.Orders.FirstOrDefaultAsync(o => o.Id == id);
    if (order == null)
        return Results.NotFound(new { Message = "Заказ не найден" });
    if (!await context.Statuses.AnyAsync(s => s.Id == request.num))
        return Results.BadRequest(new { Message = "Такого статуса не существует" });

    order.Status = request.num;
    await context.SaveChangesAsync();
    return Results.Ok();
}).RequireAuthorization(policy => policy.RequireAuthenticatedUser().RequireRole("manager"));

app.MapPatch("/api/tovars/{id}/amount", async (ClothesShopDBContext context, int id, IntRequest request) =>
{
    if (request.num < 0)
        return Results.BadRequest(new { Message = "Количество не может быть отрицательным" });

    var tovar = await context.Tovars.FirstOrDefaultAsync(t => t.Id == id);
    if (tovar == null)
        return Results.NotFound(new { Message = "Товар не найден" });

    tovar.AmountAvailiable = request.num;
    await context.SaveChangesAsync();
    return Results.Ok();
}).RequireAuthorization(policy => policy.RequireAuthenticatedUser().RequireRole("manager"));

app.MapPatch("/api/clothes/{id}/remove", async (ClothesShopDBContext context, int id) =>
{
    var clothe = await context.Clothes.FirstOrDefaultAsync(c => c.Id == id);
    if (clothe == null)
        return Results.NotFound(new { Message = "Товар не найден" });

    clothe.IsAvailiable = false;
    await context.SaveChangesAsync();
    return Results.Ok();
}).RequireAuthorization(policy => policy.RequireAuthenticatedUser().RequireRole("manager"));

app.MapPatch("/api/clothes/{id}/restore", async (ClothesShopDBContext context, int id) =>
{
    var clothe = await context.Clothes.FirstOrDefaultAsync(c => c.Id == id);
    if (clothe == null)
        return Results.NotFound(new { Message = "Товар не найден" });

    clothe.IsAvailiable = true;
    await context.SaveChangesAsync();
    return Results.Ok();
}).RequireAuthorization(policy => policy.RequireAuthenticatedUser().RequireRole("manager"));

app.Run();

string CreateToken(User user)
{
    var claims = new[]
    {
        new Claim("sub", user.Id.ToString()),
        new Claim("name", user.Login),
        new Claim("role", user.Role.Name)
    };

    var token = new JwtSecurityToken(
        issuer: AuthOptions.ISSUER,
        audience: AuthOptions.AUDIENCE,
        claims: claims,
        expires: DateTime.UtcNow.AddDays(1),
        signingCredentials: new SigningCredentials(
            AuthOptions.GetSymmetricSecurityKey(),
            SecurityAlgorithms.HmacSha256));

    return new JwtSecurityTokenHandler().WriteToken(token);
}

public record AuthRequest(string Login, string Password);
public record RegisterRequest(string Adress, string Login, string Password, string Phone);
public record NewOrderItem(int TovarId, int Quantity);
public record IntRequest(int num);
public record ClothesDto(int Id, string Name, string Description, int Price,
    string Type, int PurchaseAmount, bool IsAvailiable);
public record OrderDisplay(int Id, DateTime CreatedAt, string Status);
public record OrderItemDto(string ClotheName, string Size, int Amount);
