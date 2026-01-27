using System;
using System.Security.Cryptography;
using System.Text;

namespace WinSystemHelper
{
	public static class HybridEncryptor
	{
		public static string EncryptForSending(byte[] data, string rsaPublicKeyXml)
		{
			byte[] aesKey, aesIV, encryptedData, hmac, encryptedAesKey;

			using (Aes aes = Aes.Create())
			{
				aes.KeySize = 256;
				aes.Mode = CipherMode.CBC;
				aes.Padding = PaddingMode.PKCS7;
				aes.GenerateKey();
				aes.GenerateIV();

				aesKey = aes.Key;
				aesIV = aes.IV;

				using (ICryptoTransform encryptor = aes.CreateEncryptor())
				{
					encryptedData = encryptor.TransformFinalBlock(data, 0, data.Length);
				}
			}

			using (HMACSHA256 h = new HMACSHA256(aesKey))
			{
				byte[] ivAndCipher = new byte[aesIV.Length + encryptedData.Length];
				Buffer.BlockCopy(aesIV, 0, ivAndCipher, 0, aesIV.Length);
				Buffer.BlockCopy(encryptedData, 0, ivAndCipher, aesIV.Length, encryptedData.Length);
				hmac = h.ComputeHash(ivAndCipher);
			}

			using (RSA rsa = RSA.Create())
			{
				rsa.FromXmlString(rsaPublicKeyXml);
				encryptedAesKey = rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256);
			}

			return "{" +
				   $"\"encrypted_key\":\"{Convert.ToBase64String(encryptedAesKey)}\"," +
				   $"\"iv\":\"{Convert.ToBase64String(aesIV)}\"," +
				   $"\"encrypted_data\":\"{Convert.ToBase64String(encryptedData)}\"," +
				   $"\"hmac\":\"{Convert.ToBase64String(hmac)}\"" +
				   "}";
		}
	}
}