using System;
using System.Security.Cryptography;
using System.Text;

namespace DecodPro
{
    public enum CipherAlgorithm
    {
        FeistelCbc = 0,
        FeistelEcb = 1,
        SpnEcb = 2
    }

    // Блочные шифры с блоком 128 бит и 12 раундами:
    //  - Feistel (сеть Фейстеля, две половины по 64 бита) в режимах ECB и CBC;
    //  - SPN (подстановочно-перестановочная сеть) в режиме ECB.
    // Ключ: пароль -> SHA-256 -> мастер-ключ -> раундовые ключи (SHA-256 в режиме счётчика).
    // Результат шифрования - Base64. Для CBC случайный IV (16 байт) идёт в начале данных.
    //
    // Дополнительно:
    //  - поточный шифр ChaCha20 (RFC 8439, IETF-вариант с 96-битным nonce);
    //  - асимметричное шифрование RSA (OAEP-SHA256);
    //  - цифровая подпись RSA (PKCS#1 v1.5 + SHA-256);
    //  - цифровая подпись ECDSA (NIST P-256 + SHA-256) — «проверка на эллиптической кривой».
    public class CryptoEngine
    {
        private const int BlockSize = 16; // 128 бит
        private const int Rounds = 12;

        private static readonly byte[] SBox = new byte[256];
        private static readonly byte[] InvSBox = new byte[256];
        private static readonly int[] PermFwd = new int[128];
        private static readonly int[] PermInv = new int[128];

        static CryptoEngine()
        {
            BuildSBox();
            for (int i = 0; i < 128; i++)
            {
                PermFwd[i] = (i * 37) & 127;
                PermInv[PermFwd[i]] = i;
            }
        }

        // ================= Публичный интерфейс (блочные шифры) =================

        public string Encrypt(CipherAlgorithm alg, string plainText, string password)
        {
            byte[] master = Sha256(Encoding.UTF8.GetBytes(password));
            byte[] data = Pad(Encoding.UTF8.GetBytes(plainText));

            Func<byte[], byte[]> enc;
            bool cbc = alg == CipherAlgorithm.FeistelCbc;
            GetBlockFunctions(alg, master, out enc, out _);

            byte[] result;
            if (cbc)
            {
                byte[] iv = new byte[BlockSize];
                using (var rng = RandomNumberGenerator.Create())
                    rng.GetBytes(iv);

                result = new byte[BlockSize + data.Length];
                Array.Copy(iv, 0, result, 0, BlockSize);

                byte[] prev = iv;
                for (int off = 0; off < data.Length; off += BlockSize)
                {
                    byte[] block = new byte[BlockSize];
                    for (int i = 0; i < BlockSize; i++)
                        block[i] = (byte)(data[off + i] ^ prev[i]);
                    prev = enc(block);
                    Array.Copy(prev, 0, result, BlockSize + off, BlockSize);
                }
            }
            else
            {
                result = new byte[data.Length];
                for (int off = 0; off < data.Length; off += BlockSize)
                {
                    byte[] block = new byte[BlockSize];
                    Array.Copy(data, off, block, 0, BlockSize);
                    Array.Copy(enc(block), 0, result, off, BlockSize);
                }
            }

            return Convert.ToBase64String(result);
        }

        public string Decrypt(CipherAlgorithm alg, string base64Text, string password)
        {
            byte[] master = Sha256(Encoding.UTF8.GetBytes(password));
            byte[] data = Convert.FromBase64String(base64Text.Trim());

            Func<byte[], byte[]> dec;
            bool cbc = alg == CipherAlgorithm.FeistelCbc;
            GetBlockFunctions(alg, master, out _, out dec);

            int minLen = cbc ? 2 * BlockSize : BlockSize;
            if (data.Length < minLen || data.Length % BlockSize != 0)
                throw new CryptographicException("Некорректная длина шифртекста.");

            byte[] plain;
            if (cbc)
            {
                plain = new byte[data.Length - BlockSize];
                byte[] prev = new byte[BlockSize];
                Array.Copy(data, 0, prev, 0, BlockSize);

                for (int off = BlockSize; off < data.Length; off += BlockSize)
                {
                    byte[] block = new byte[BlockSize];
                    Array.Copy(data, off, block, 0, BlockSize);
                    byte[] d = dec(block);
                    for (int i = 0; i < BlockSize; i++)
                        plain[off - BlockSize + i] = (byte)(d[i] ^ prev[i]);
                    prev = block;
                }
            }
            else
            {
                plain = new byte[data.Length];
                for (int off = 0; off < data.Length; off += BlockSize)
                {
                    byte[] block = new byte[BlockSize];
                    Array.Copy(data, off, block, 0, BlockSize);
                    Array.Copy(dec(block), 0, plain, off, BlockSize);
                }
            }

            return Encoding.UTF8.GetString(Unpad(plain));
        }

        // Криптографическая хэш-функция SHA-256 (hex-строка).
        public string HashSha256(string text)
        {
            byte[] h = Sha256(Encoding.UTF8.GetBytes(text));
            var sb = new StringBuilder(h.Length * 2);
            foreach (byte b in h) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        // ================= Поточный шифр ChaCha20 (RFC 8439) =================

        public string EncryptChaCha20(string plainText, string password)
        {
            byte[] key = Sha256(Encoding.UTF8.GetBytes(password));
            byte[] nonce = new byte[12];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(nonce);

            byte[] plain = Encoding.UTF8.GetBytes(plainText);
            byte[] cipher = ChaCha20Process(plain, key, nonce, 1u);

            byte[] result = new byte[12 + cipher.Length];
            Array.Copy(nonce, 0, result, 0, 12);
            Array.Copy(cipher, 0, result, 12, cipher.Length);

            return Convert.ToBase64String(result);
        }

        public string DecryptChaCha20(string base64Text, string password)
        {
            byte[] key = Sha256(Encoding.UTF8.GetBytes(password));
            byte[] data = Convert.FromBase64String(base64Text.Trim());

            if (data.Length < 12)
                throw new CryptographicException("Некорректная длина шифртекста ChaCha20.");

            byte[] nonce = new byte[12];
            Array.Copy(data, 0, nonce, 0, 12);

            byte[] cipher = new byte[data.Length - 12];
            Array.Copy(data, 12, cipher, 0, cipher.Length);

            byte[] plain = ChaCha20Process(cipher, key, nonce, 1u);
            return Encoding.UTF8.GetString(plain);
        }

        private static byte[] ChaCha20Process(byte[] input, byte[] key, byte[] nonce, uint counter)
        {
            if (key.Length != 32) throw new ArgumentException("Ключ ChaCha20 должен быть 32 байта.");
            if (nonce.Length != 12) throw new ArgumentException("Nonce ChaCha20 должен быть 12 байт.");

            byte[] output = new byte[input.Length];
            byte[] block = new byte[64];
            int pos = 0;

            while (pos < input.Length)
            {
                ChaCha20Block(key, nonce, counter, block);

                int n = Math.Min(64, input.Length - pos);
                for (int i = 0; i < n; i++)
                    output[pos + i] = (byte)(input[pos + i] ^ block[i]);

                pos += n;
                counter++;
            }
            return output;
        }

        private static void ChaCha20Block(byte[] key, byte[] nonce, uint counter, byte[] output)
        {
            uint[] state = new uint[16];
            state[0] = 0x61707865;
            state[1] = 0x3320646e;
            state[2] = 0x79622d32;
            state[3] = 0x6b206574;

            for (int i = 0; i < 8; i++)
                state[4 + i] = LoadU32LE(key, i * 4);

            state[12] = counter;
            state[13] = LoadU32LE(nonce, 0);
            state[14] = LoadU32LE(nonce, 4);
            state[15] = LoadU32LE(nonce, 8);

            uint[] x = (uint[])state.Clone();

            for (int i = 0; i < 10; i++)
            {
                Qr(x, 0, 4, 8, 12);
                Qr(x, 1, 5, 9, 13);
                Qr(x, 2, 6, 10, 14);
                Qr(x, 3, 7, 11, 15);

                Qr(x, 0, 5, 10, 15);
                Qr(x, 1, 6, 11, 12);
                Qr(x, 2, 7, 8, 13);
                Qr(x, 3, 4, 9, 14);
            }

            for (int i = 0; i < 16; i++)
                StoreU32LE(output, i * 4, x[i] + state[i]);
        }

        private static void Qr(uint[] x, int a, int b, int c, int d)
        {
            x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 16);
            x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 12);
            x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 8);
            x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 7);
        }

        private static uint Rotl32(uint x, int n) => (x << n) | (x >> (32 - n));

        private static uint LoadU32LE(byte[] b, int off)
        {
            return (uint)b[off]
                 | ((uint)b[off + 1] << 8)
                 | ((uint)b[off + 2] << 16)
                 | ((uint)b[off + 3] << 24);
        }

        private static void StoreU32LE(byte[] b, int off, uint v)
        {
            b[off] = (byte)v;
            b[off + 1] = (byte)(v >> 8);
            b[off + 2] = (byte)(v >> 16);
            b[off + 3] = (byte)(v >> 24);
        }

        // ================= Выбор шифра и ключи =================

        private static void GetBlockFunctions(CipherAlgorithm alg, byte[] master,
            out Func<byte[], byte[]> enc, out Func<byte[], byte[]> dec)
        {
            if (alg == CipherAlgorithm.SpnEcb)
            {
                byte[] raw = DeriveBytes(master, "SPN", (Rounds + 1) * BlockSize);
                byte[][] rk = new byte[Rounds + 1][];
                for (int i = 0; i <= Rounds; i++)
                {
                    rk[i] = new byte[BlockSize];
                    Array.Copy(raw, i * BlockSize, rk[i], 0, BlockSize);
                }
                enc = b => SpnBlock(b, rk, true);
                dec = b => SpnBlock(b, rk, false);
            }
            else
            {
                byte[] raw = DeriveBytes(master, "FEISTEL", Rounds * 8);
                ulong[] rk = new ulong[Rounds];
                for (int i = 0; i < Rounds; i++)
                    rk[i] = Load64(raw, i * 8);
                enc = b => FeistelBlock(b, rk, true);
                dec = b => FeistelBlock(b, rk, false);
            }
        }

        private static byte[] DeriveBytes(byte[] master, string label, int length)
        {
            byte[] lab = Encoding.UTF8.GetBytes(label);
            byte[] output = new byte[length];
            int off = 0;
            uint counter = 0;

            while (off < length)
            {
                byte[] input = new byte[master.Length + lab.Length + 4];
                Array.Copy(master, 0, input, 0, master.Length);
                Array.Copy(lab, 0, input, master.Length, lab.Length);
                int p = master.Length + lab.Length;
                input[p] = (byte)(counter >> 24);
                input[p + 1] = (byte)(counter >> 16);
                input[p + 2] = (byte)(counter >> 8);
                input[p + 3] = (byte)counter;

                byte[] h = Sha256(input);
                int n = Math.Min(h.Length, length - off);
                Array.Copy(h, 0, output, off, n);
                off += n;
                counter++;
            }
            return output;
        }

        // ================= реализация SHA-256 (FIPS 180-4) =================

        private static readonly uint[] K = new uint[64]
        {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };

        private static byte[] Sha256(byte[] data)
        {
            uint h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
            uint h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

            int originalLen = data.Length;
            int bitLenLow = (int)((long)originalLen * 8);
            int padLen = (56 - (originalLen + 1) % 64 + 64) % 64;
            byte[] msg = new byte[originalLen + 1 + padLen + 8];

            Array.Copy(data, msg, originalLen);
            msg[originalLen] = 0x80;

            msg[msg.Length - 4] = (byte)(bitLenLow >> 24);
            msg[msg.Length - 3] = (byte)(bitLenLow >> 16);
            msg[msg.Length - 2] = (byte)(bitLenLow >> 8);
            msg[msg.Length - 1] = (byte)bitLenLow;

            uint[] w = new uint[64];
            for (int off = 0; off < msg.Length; off += 64)
            {
                for (int i = 0; i < 16; i++)
                    w[i] = ((uint)msg[off + i * 4] << 24)
                         | ((uint)msg[off + i * 4 + 1] << 16)
                         | ((uint)msg[off + i * 4 + 2] << 8)
                         | (uint)msg[off + i * 4 + 3];

                for (int i = 16; i < 64; i++)
                {
                    uint s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                    uint s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }

                uint a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;

                for (int i = 0; i < 64; i++)
                {
                    uint S1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
                    uint ch = (e & f) ^ (~e & g);
                    uint temp1 = h + S1 + ch + K[i] + w[i];
                    uint S0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
                    uint maj = (a & b) ^ (a & c) ^ (b & c);
                    uint temp2 = S0 + maj;

                    h = g; g = f; f = e;
                    e = d + temp1;
                    d = c; c = b; b = a;
                    a = temp1 + temp2;
                }

                h0 += a; h1 += b; h2 += c; h3 += d;
                h4 += e; h5 += f; h6 += g; h7 += h;
            }

            byte[] result = new byte[32];
            StoreU32(result, 0, h0); StoreU32(result, 4, h1);
            StoreU32(result, 8, h2); StoreU32(result, 12, h3);
            StoreU32(result, 16, h4); StoreU32(result, 20, h5);
            StoreU32(result, 24, h6); StoreU32(result, 28, h7);
            return result;
        }

        private static uint Rotr(uint x, int n) => (x >> n) | (x << (32 - n));

        private static void StoreU32(byte[] b, int off, uint v)
        {
            b[off] = (byte)(v >> 24);
            b[off + 1] = (byte)(v >> 16);
            b[off + 2] = (byte)(v >> 8);
            b[off + 3] = (byte)v;
        }

        // ================= Сеть Фейстеля (12 раундов, блок 128 бит) =================

        private static byte[] FeistelBlock(byte[] block, ulong[] rk, bool encrypt)
        {
            ulong left = Load64(block, 0);
            ulong right = Load64(block, 8);

            for (int r = 0; r < Rounds; r++)
            {
                ulong k = rk[encrypt ? r : Rounds - 1 - r];
                ulong t = left ^ FeistelF(right, k);
                left = right;
                right = t;
            }

            byte[] result = new byte[BlockSize];
            Store64(result, 0, right);
            Store64(result, 8, left);
            return result;
        }

        private static ulong FeistelF(ulong x, ulong k)
        {
            x ^= k;
            x = SubBytes64(x);
            x ^= Rotl64(x, 13) ^ Rotl64(x, 37);
            x = SubBytes64(x);
            x ^= Rotl64(x, 23) ^ Rotl64(x, 51);
            return x;
        }

        private static ulong SubBytes64(ulong x)
        {
            ulong r = 0;
            for (int i = 0; i < 8; i++)
                r |= (ulong)SBox[(int)((x >> (8 * i)) & 0xFF)] << (8 * i);
            return r;
        }

        private static ulong Rotl64(ulong x, int n)
        {
            return (x << n) | (x >> (64 - n));
        }

        // ================= SPN (12 раундов, блок 128 бит) =================

        private static byte[] SpnBlock(byte[] input, byte[][] rk, bool encrypt)
        {
            byte[] s = (byte[])input.Clone();

            if (encrypt)
            {
                for (int r = 0; r < Rounds; r++)
                {
                    XorInto(s, rk[r]);
                    for (int i = 0; i < BlockSize; i++) s[i] = SBox[s[i]];
                    if (r < Rounds - 1) s = Permute(s, PermFwd);
                }
                XorInto(s, rk[Rounds]);
            }
            else
            {
                XorInto(s, rk[Rounds]);
                for (int r = Rounds - 1; r >= 0; r--)
                {
                    if (r < Rounds - 1) s = Permute(s, PermInv);
                    for (int i = 0; i < BlockSize; i++) s[i] = InvSBox[s[i]];
                    XorInto(s, rk[r]);
                }
            }
            return s;
        }

        private static byte[] Permute(byte[] s, int[] map)
        {
            byte[] r = new byte[BlockSize];
            for (int i = 0; i < 128; i++)
            {
                if (((s[i >> 3] >> (i & 7)) & 1) != 0)
                {
                    int j = map[i];
                    r[j >> 3] |= (byte)(1 << (j & 7));
                }
            }
            return r;
        }

        private static void XorInto(byte[] a, byte[] b)
        {
            for (int i = 0; i < a.Length; i++)
                a[i] ^= b[i];
        }

        // ================= S-блок (строится в коде, как в AES) =================

        private static void BuildSBox()
        {
            byte p = 1, q = 1;
            do
            {
                p = (byte)(p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1B : 0));

                q = (byte)(q ^ (q << 1));
                q = (byte)(q ^ (q << 2));
                q = (byte)(q ^ (q << 4));
                if ((q & 0x80) != 0) q ^= 0x09;

                byte x = (byte)(q ^ Rotl8(q, 1) ^ Rotl8(q, 2) ^ Rotl8(q, 3) ^ Rotl8(q, 4));
                SBox[p] = (byte)(x ^ 0x63);
            } while (p != 1);

            SBox[0] = 0x63;
            for (int i = 0; i < 256; i++)
                InvSBox[SBox[i]] = (byte)i;
        }

        private static byte Rotl8(byte x, int n)
        {
            return (byte)((x << n) | (x >> (8 - n)));
        }

        // ================= Вспомогательные функции =================

        private static ulong Load64(byte[] b, int off)
        {
            ulong v = 0;
            for (int i = 0; i < 8; i++)
                v = (v << 8) | b[off + i];
            return v;
        }

        private static void Store64(byte[] b, int off, ulong v)
        {
            for (int i = 7; i >= 0; i--)
            {
                b[off + i] = (byte)v;
                v >>= 8;
            }
        }

        private static byte[] Pad(byte[] data)
        {
            int pad = BlockSize - data.Length % BlockSize;
            byte[] r = new byte[data.Length + pad];
            Array.Copy(data, r, data.Length);
            for (int i = data.Length; i < r.Length; i++)
                r[i] = (byte)pad;
            return r;
        }

        private static byte[] Unpad(byte[] data)
        {
            int pad = data[data.Length - 1];
            if (pad < 1 || pad > BlockSize || pad > data.Length)
                throw new CryptographicException("Неверный ключ или повреждённые данные.");
            for (int i = data.Length - pad; i < data.Length; i++)
                if (data[i] != pad)
                    throw new CryptographicException("Неверный ключ или повреждённые данные.");

            byte[] r = new byte[data.Length - pad];
            Array.Copy(data, r, r.Length);
            return r;
        }

        // ================= Асимметричное шифрование (RSA) =================

        public string EncryptAsymmetric(string plainText, string publicKeyBase64)
        {
            byte[] data = Encoding.UTF8.GetBytes(plainText);
            byte[] keyBytes = Convert.FromBase64String(publicKeyBase64);
            string publicXml = Encoding.UTF8.GetString(keyBytes);

            using (var rsa = RSA.Create())
            {
                rsa.FromXmlString(publicXml);
                byte[] encrypted = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
                return Convert.ToBase64String(encrypted);
            }
        }

        public string DecryptAsymmetric(string cipherBase64, string privateKeyBase64)
        {
            byte[] cipher = Convert.FromBase64String(cipherBase64);
            byte[] keyBytes = Convert.FromBase64String(privateKeyBase64);
            string privateXml = Encoding.UTF8.GetString(keyBytes);

            using (var rsa = RSA.Create())
            {
                rsa.FromXmlString(privateXml);
                byte[] decrypted = rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA256);
                return Encoding.UTF8.GetString(decrypted);
            }
        }

        // ================= Цифровая подпись (RSA + SHA-256) =================

        public (string PublicKey, string PrivateKey) GenerateSigningKeyPair()
        {
            using (var rsa = RSA.Create(2048))
            {
                string privateXml = rsa.ToXmlString(true);
                string publicXml = rsa.ToXmlString(false);
                return (Convert.ToBase64String(Encoding.UTF8.GetBytes(publicXml)),
                        Convert.ToBase64String(Encoding.UTF8.GetBytes(privateXml)));
            }
        }

        public string SignData(string plainText, string privateKeyBase64)
        {
            byte[] data = Encoding.UTF8.GetBytes(plainText);
            byte[] keyBytes = Convert.FromBase64String(privateKeyBase64);
            string privateXml = Encoding.UTF8.GetString(keyBytes);

            using (var rsa = RSA.Create())
            {
                rsa.FromXmlString(privateXml);
                byte[] signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                return Convert.ToBase64String(signature);
            }
        }

        public bool VerifySignature(string plainText, string signatureBase64, string publicKeyBase64)
        {
            byte[] data = Encoding.UTF8.GetBytes(plainText);
            byte[] signature = Convert.FromBase64String(signatureBase64);
            byte[] keyBytes = Convert.FromBase64String(publicKeyBase64);
            string publicXml = Encoding.UTF8.GetString(keyBytes);

            using (var rsa = RSA.Create())
            {
                rsa.FromXmlString(publicXml);
                return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
        }

        // ================= Цифровая подпись ECDSA (NIST P-256) =================
        // «Проверка на эллиптической кривой»: ключи и подпись на кривой P-256.
        // Формат ключей: Base64( PEM/DER ) — используем ExportSubjectPublicKeyInfo
        // и ExportPkcs8PrivateKey для переносимости.

        public (string PublicKey, string PrivateKey) GenerateEcdsaKeyPair()
        {
            using (var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                byte[] pub = ecdsa.ExportSubjectPublicKeyInfo();
                byte[] priv = ecdsa.ExportPkcs8PrivateKey();

                return (Convert.ToBase64String(pub),
                        Convert.ToBase64String(priv));
            }
        }

        public string SignDataEcdsa(string plainText, string privateKeyBase64)
        {
            byte[] data = Encoding.UTF8.GetBytes(plainText);
            byte[] keyBytes = Convert.FromBase64String(privateKeyBase64);

            using (var ecdsa = ECDsa.Create())
            {
                ecdsa.ImportPkcs8PrivateKey(keyBytes, out _);
                byte[] signature = ecdsa.SignData(data, HashAlgorithmName.SHA256);
                return Convert.ToBase64String(signature);
            }
        }

        public bool VerifySignatureEcdsa(string plainText, string signatureBase64, string publicKeyBase64)
        {
            byte[] data = Encoding.UTF8.GetBytes(plainText);
            byte[] signature = Convert.FromBase64String(signatureBase64);
            byte[] keyBytes = Convert.FromBase64String(publicKeyBase64);

            using (var ecdsa = ECDsa.Create())
            {
                ecdsa.ImportSubjectPublicKeyInfo(keyBytes, out _);
                return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
            }
        }

        // Дополнительно: точка на кривой P-256 (для отображения/проверки).
        // Возвращает "X=...; Y=..." в hex либо бросает исключение, если ключ не на кривой.
        public string GetEcdsaPublicPointHex(string publicKeyBase64)
        {
            byte[] keyBytes = Convert.FromBase64String(publicKeyBase64);
            using (var ecdsa = ECDsa.Create())
            {
                ecdsa.ImportSubjectPublicKeyInfo(keyBytes, out _);
                ECParameters p = ecdsa.ExportParameters(false);

                // Проверка, что точка лежит на кривой P-256 (y^2 = x^3 - 3x + b mod p).
                if (!IsOnP256(p.Q.X, p.Q.Y))
                    throw new CryptographicException("Точка не лежит на кривой P-256.");

                return "X=" + ToHex(p.Q.X) + Environment.NewLine +
                       "Y=" + ToHex(p.Q.Y);
            }
        }

        private static bool IsOnP256(byte[] xBytes, byte[] yBytes)
        {
            if (xBytes == null || yBytes == null) return false;
            if (xBytes.Length != 32 || yBytes.Length != 32) return false;

            // Параметры P-256 (secp256r1).
            // p = 2^256 - 2^224 + 2^192 + 2^96 - 1
            // b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

            // Для проверки достаточно использовать System.Numerics.BigInteger.
            // Здесь работаем с BigInteger из байтов (big-endian).
            var x = new System.Numerics.BigInteger(xBytes, isUnsigned: true, isBigEndian: true);
            var y = new System.Numerics.BigInteger(yBytes, isUnsigned: true, isBigEndian: true);

            var p = System.Numerics.BigInteger.Parse(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
                System.Globalization.NumberStyles.HexNumber);
            var b = System.Numerics.BigInteger.Parse(
                "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
                System.Globalization.NumberStyles.HexNumber);

            var left = System.Numerics.BigInteger.ModPow(y, 2, p);
            var right = System.Numerics.BigInteger.ModPow(x, 3, p)
                      - 3 * x + b;
            right = ((right % p) + p) % p;

            return left == right;
        }

        private static string ToHex(byte[] data)
        {
            if (data == null) return "";
            var sb = new StringBuilder(data.Length * 2);
            foreach (byte v in data) sb.Append(v.ToString("x2"));
            return sb.ToString();
        }
    }
}