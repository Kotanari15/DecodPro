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
            // Битовая перестановка 128 бит: бит i -> бит (i*37) mod 128 (37 взаимно просто с 128).
            for (int i = 0; i < 128; i++)
            {
                PermFwd[i] = (i * 37) & 127;
                PermInv[PermFwd[i]] = i;
            }
        }

        // ================= Публичный интерфейс =================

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
                Array.Copy(data, 0, prev, 0, BlockSize); // IV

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
            foreach (byte b in h)
                sb.Append(b.ToString("x2"));
            return sb.ToString();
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

        // Расширение ключа: SHA-256(master || label || counter) подряд, пока не хватит байт.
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

        private static byte[] Sha256(byte[] data)
        {
            using (var sha = SHA256.Create())
                return sha.ComputeHash(data);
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

            // Финальная перестановка половин; расшифрование - те же раунды с обратным порядком ключей.
            byte[] result = new byte[BlockSize];
            Store64(result, 0, right);
            Store64(result, 8, left);
            return result;
        }

        // Раундовая функция F: XOR с ключом, S-блоки, линейное перемешивание, ещё слой S-блоков.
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
        // Раунд: XOR с ключом -> S-блоки (по байтам) -> битовая перестановка (кроме последнего раунда).
        // После 12 раундов - заключительное забеливание ключом rk[12].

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
                // p *= 3 в GF(2^8)
                p = (byte)(p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1B : 0));

                // q /= 3 в GF(2^8)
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

        // Дополнение PKCS#7 до кратности 16 байт.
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
    }
}