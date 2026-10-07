using System;
using System.Runtime.InteropServices;
using System.Text;

namespace DecodPro
{
    // Низкоуровневые объявления функций из CryptoLib.dll.
    // ВАЖНО: имя DLL, соглашение о вызове (Cdecl) и CharSet должны точно
    // соответствовать тому, как функции экспортированы в CryptoLib.c/.h.
    internal static class NativeCrypto
    {
        private const string DllName = "Cryptolib.dll";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Unicode)]
        public static extern void CaesarTransform(
            string input,
            int shift,
            StringBuilder output,
            int outputCapacity);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Unicode)]
        public static extern void AtbashTransform(
            string input,
            StringBuilder output,
            int outputCapacity);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void XorTransform(
            byte[] input,
            int inputLen,
            byte[] key,
            int keyLen,
            byte[] output);
    }

    // Удобные высокоуровневые методы для формы: работают со string/byte[]
    // и сами готовят буферы для вызова нативного кода.
    internal static class CryptoHelper
    {
        public static string Caesar(string text, int shift)
        {
            var output = new StringBuilder(text.Length + 1);
            NativeCrypto.CaesarTransform(text, shift, output, output.Capacity);
            return output.ToString();
        }

        public static string Atbash(string text)
        {
            var output = new StringBuilder(text.Length + 1);
            NativeCrypto.AtbashTransform(text, output, output.Capacity);
            return output.ToString();
        }

        // Результат XOR-шифрования возвращается в Base64 (в тексте могут быть
        // непечатаемые байты после XOR).
        public static string XorEncrypt(string text, string key)
        {
            byte[] data = Encoding.UTF8.GetBytes(text);
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] output = new byte[data.Length];

            NativeCrypto.XorTransform(data, data.Length, keyBytes, keyBytes.Length, output);
            return Convert.ToBase64String(output);
        }

        // На вход ожидается строка в Base64 (результат XorEncrypt).
        public static string XorDecrypt(string base64Text, string key)
        {
            byte[] data = Convert.FromBase64String(base64Text);
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] output = new byte[data.Length];

            NativeCrypto.XorTransform(data, data.Length, keyBytes, keyBytes.Length, output);
            return Encoding.UTF8.GetString(output);
        }
    }
}