using System.IO;
using System.IO.Compression;
using System.Text;

namespace WinSystemHelper
{
	public static class GzipHelper
	{

		public static byte[] CompressString(string text)
		{
			byte[] inputBytes = Encoding.UTF8.GetBytes(text);
			using (var output = new System.IO.MemoryStream())
			{
				// Use the compression stream without the 'CompressionLevel' enum 
				// to avoid some metadata bloat
				using (var gzip = new System.IO.Compression.GZipStream(output, (System.IO.Compression.CompressionMode)1))
				{
					gzip.Write(inputBytes, 0, inputBytes.Length);
				}
				return output.ToArray();
			}
		}
	}
}