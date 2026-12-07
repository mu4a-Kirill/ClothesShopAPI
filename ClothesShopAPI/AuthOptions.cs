using Microsoft.IdentityModel.Tokens;
using System.Text;

namespace ClothesShopAPI;

/// <summary>
/// Параметры JWT-токена: издатель, получатель и секретный ключ.
/// </summary>
public static class AuthOptions
{
    public const string ISSUER = "ClothesShopServer";
    public const string AUDIENCE = "ClothesShopClient";
    const string KEY = "clothes_shop_super_secret_key_32bytes!";
    public static SymmetricSecurityKey GetSymmetricSecurityKey() =>
        new SymmetricSecurityKey(Encoding.UTF8.GetBytes(KEY));
}
