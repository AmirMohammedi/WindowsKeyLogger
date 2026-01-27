using System;
using System.Text;

namespace WinSystemHelper
{
	public static class KeyHelper
	{
		private const string _k = "PFJTQUtleVZhbHVlPjxNb2R1bHVzPnM1TUVnTDV2NXQyMUNhN0grOU1qdENReG9JRi85Q3NDV04yYWdHR1VYdXo3eWVvRW51SUZNd2RRRExwRmYyNXpMRkZSdHZCS0phdEtSR29SOUF1QWhqUG5GOWdGaXY5OTJyZElZdWxnemJZaTAwdTl4d0NxejV2Z0VDcHd1ekVINXFlb041R0JLaXVUekpvWWUyVXJYZWw3UURLTUd1THZXZmlTczB3YVVwRk1DWGZqZ1lwNGNpWktkbjFpSi8vSWx4QzB6a0FXVWw1ejdtMy9iSlA3S1FQcmRaRjh0OFZiTVp3MUtURDFaWmhaY0tsUE9tRTRORVVYRGxMb0lvRWR2dmFtVVF0dEMzNzZBNWlkdm1EbkhINDdvVFVVdktldGcwdUE0RnlKSlpDdEgwWnBpY1RFM2JxSEUwc0tGYlA5ZjZEb20vSWV0NWFCNjQvWklZU0hvUT09PC9Nb2R1bHVzPjxFeHBvbmVudD5BUUFCPC9FeHBvbmVudD48L1JTQUtleVZhbHVlPg==";

		public static string GetPublicKey()
		{
			try
			{
				byte[] data = Convert.FromBase64String(_k);
				return Encoding.UTF8.GetString(data);
			}
			catch
			{
				return string.Empty;
			}
		}
	}
}