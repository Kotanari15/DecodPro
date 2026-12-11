using System;
using System.Drawing;
using System.Security.Cryptography;
using System.Windows.Forms;

namespace DecodPro
{
    public class MainForm : Form
    {
        private readonly CryptoEngine crypto = new CryptoEngine();

        // ===== Симметричное шифрование + хэш =====
        private readonly Label labelAlgorithm = new Label();
        private readonly ComboBox comboBoxAlgorithm = new ComboBox();
        private readonly Label labelKey = new Label();
        private readonly TextBox textBoxKey = new TextBox();
        private readonly Label labelInput = new Label();
        private readonly TextBox textBoxInput = new TextBox();
        private readonly Label labelOutput = new Label();
        private readonly TextBox textBoxOutput = new TextBox();
        private readonly Button buttonEncrypt = new Button();
        private readonly Button buttonDecrypt = new Button();
        private readonly Button buttonHash = new Button();
        private readonly Button buttonClear = new Button();

        // ===== RSA (шифрование + подпись) =====
        private readonly Label labelRsaKeys = new Label();
        private readonly TextBox textBoxPublicKey = new TextBox();
        private readonly TextBox textBoxPrivateKey = new TextBox();
        private readonly Label labelSignature = new Label();
        private readonly TextBox textBoxSignature = new TextBox();

        private readonly Button buttonGenKeys = new Button();
        private readonly Button buttonSign = new Button();
        private readonly Button buttonVerify = new Button();
        private readonly Button buttonRsaEncrypt = new Button();
        private readonly Button buttonRsaDecrypt = new Button();

        // ===== ECDSA (эллиптическая кривая P-256) =====
        private readonly Label labelEcKeys = new Label();
        private readonly TextBox textBoxEcPublicKey = new TextBox();
        private readonly TextBox textBoxEcPrivateKey = new TextBox();
        private readonly Label labelEcSignature = new Label();
        private readonly TextBox textBoxEcSignature = new TextBox();
        private readonly Label labelEcPoint = new Label();
        private readonly TextBox textBoxEcPoint = new TextBox();

        private readonly Button buttonGenEcKeys = new Button();
        private readonly Button buttonEcSign = new Button();
        private readonly Button buttonEcVerify = new Button();

        public MainForm()
        {
            InitializeComponent();
        }

        private void InitializeComponent()
        {
            SuspendLayout();

            // ================= Симметричная часть =================

            labelAlgorithm.Text = "Алгоритм:";
            labelAlgorithm.Location = new Point(20, 20);
            labelAlgorithm.AutoSize = true;

            comboBoxAlgorithm.Location = new Point(120, 17);
            comboBoxAlgorithm.Width = 200;
            comboBoxAlgorithm.DropDownStyle = ComboBoxStyle.DropDownList;
            comboBoxAlgorithm.Items.AddRange(new object[]
            {
                "Feistel-CBC",
                "Feistel-ECB",
                "SPN-ECB",
                "ChaCha20"
            });
            comboBoxAlgorithm.SelectedIndex = 0;

            labelKey.Text = "Ключ (пароль):";
            labelKey.Location = new Point(20, 55);
            labelKey.AutoSize = true;

            textBoxKey.Location = new Point(180, 52);
            textBoxKey.Width = 140;
            textBoxKey.Text = "secret";

            labelInput.Text = "Исходный текст:";
            labelInput.Location = new Point(20, 90);
            labelInput.AutoSize = true;

            textBoxInput.Location = new Point(20, 110);
            textBoxInput.Size = new Size(440, 80);
            textBoxInput.Multiline = true;
            textBoxInput.ScrollBars = ScrollBars.Vertical;

            labelOutput.Text = "Результат:";
            labelOutput.Location = new Point(20, 200);
            labelOutput.AutoSize = true;

            textBoxOutput.Location = new Point(20, 220);
            textBoxOutput.Size = new Size(440, 80);
            textBoxOutput.Multiline = true;
            textBoxOutput.ScrollBars = ScrollBars.Vertical;
            textBoxOutput.ReadOnly = true;

            buttonEncrypt.Text = "Зашифровать";
            buttonEncrypt.Location = new Point(20, 320);
            buttonEncrypt.Size = new Size(100, 35);
            buttonEncrypt.Click += (s, e) => Process(encrypt: true);

            buttonDecrypt.Text = "Расшифровать";
            buttonDecrypt.Location = new Point(130, 320);
            buttonDecrypt.Size = new Size(100, 35);
            buttonDecrypt.Click += (s, e) => Process(encrypt: false);

            buttonHash.Text = "SHA-256";
            buttonHash.Location = new Point(240, 320);
            buttonHash.Size = new Size(100, 35);
            buttonHash.Click += (s, e) => ComputeHash();

            buttonClear.Text = "Очистить";
            buttonClear.Location = new Point(350, 320);
            buttonClear.Size = new Size(110, 35);
            buttonClear.Click += (s, e) =>
            {
                textBoxInput.Text = "";
                textBoxOutput.Text = "";
                textBoxSignature.Text = "";
                textBoxEcSignature.Text = "";
            };

            // ================= RSA =================

            labelRsaKeys.Text = "Ключи RSA (Base64):";
            labelRsaKeys.Location = new Point(20, 365);
            labelRsaKeys.AutoSize = true;

            textBoxPublicKey.Location = new Point(20, 385);
            textBoxPublicKey.Size = new Size(220, 50);
            textBoxPublicKey.Multiline = true;
            textBoxPublicKey.ScrollBars = ScrollBars.Vertical;
            textBoxPublicKey.ReadOnly = true;
            textBoxPublicKey.Font = new Font("Consolas", 8f);

            textBoxPrivateKey.Location = new Point(250, 385);
            textBoxPrivateKey.Size = new Size(220, 50);
            textBoxPrivateKey.Multiline = true;
            textBoxPrivateKey.ScrollBars = ScrollBars.Vertical;
            textBoxPrivateKey.ReadOnly = true;
            textBoxPrivateKey.Font = new Font("Consolas", 8f);

            labelSignature.Text = "Подпись RSA (Base64):";
            labelSignature.Location = new Point(20, 445);
            labelSignature.AutoSize = true;

            textBoxSignature.Location = new Point(20, 465);
            textBoxSignature.Size = new Size(440, 40);
            textBoxSignature.Multiline = true;
            textBoxSignature.ScrollBars = ScrollBars.Vertical;
            textBoxSignature.Font = new Font("Consolas", 8f);

            buttonGenKeys.Text = "RSA-ключи";
            buttonGenKeys.Location = new Point(20, 515);
            buttonGenKeys.Size = new Size(100, 35);
            buttonGenKeys.Click += (s, e) => GenerateKeys();

            buttonSign.Text = "RSA-подписать";
            buttonSign.Location = new Point(130, 515);
            buttonSign.Size = new Size(110, 35);
            buttonSign.Click += (s, e) => SignInput();

            buttonVerify.Text = "RSA-проверить";
            buttonVerify.Location = new Point(250, 515);
            buttonVerify.Size = new Size(110, 35);
            buttonVerify.Click += (s, e) => VerifyInput();

            buttonRsaEncrypt.Text = "RSA-шифр";
            buttonRsaEncrypt.Location = new Point(370, 515);
            buttonRsaEncrypt.Size = new Size(90, 35);
            buttonRsaEncrypt.Click += (s, e) => RsaEncryptInput();

            buttonRsaDecrypt.Text = "RSA-расшифр";
            buttonRsaDecrypt.Location = new Point(370, 555);
            buttonRsaDecrypt.Size = new Size(90, 35);
            buttonRsaDecrypt.Click += (s, e) => RsaDecryptInput();

            // ================= ECDSA (эллиптическая кривая P-256) =================

            labelEcKeys.Text = "Ключи ECDSA P-256 (Base64):";
            labelEcKeys.Location = new Point(20, 600);
            labelEcKeys.AutoSize = true;

            textBoxEcPublicKey.Location = new Point(20, 620);
            textBoxEcPublicKey.Size = new Size(220, 50);
            textBoxEcPublicKey.Multiline = true;
            textBoxEcPublicKey.ScrollBars = ScrollBars.Vertical;
            textBoxEcPublicKey.ReadOnly = true;
            textBoxEcPublicKey.Font = new Font("Consolas", 8f);

            textBoxEcPrivateKey.Location = new Point(250, 620);
            textBoxEcPrivateKey.Size = new Size(220, 50);
            textBoxEcPrivateKey.Multiline = true;
            textBoxEcPrivateKey.ScrollBars = ScrollBars.Vertical;
            textBoxEcPrivateKey.ReadOnly = true;
            textBoxEcPrivateKey.Font = new Font("Consolas", 8f);

            labelEcPoint.Text = "Точка на кривой (X/Y hex):";
            labelEcPoint.Location = new Point(20, 680);
            labelEcPoint.AutoSize = true;

            textBoxEcPoint.Location = new Point(20, 700);
            textBoxEcPoint.Size = new Size(220, 50);
            textBoxEcPoint.Multiline = true;
            textBoxEcPoint.ScrollBars = ScrollBars.Vertical;
            textBoxEcPoint.ReadOnly = true;
            textBoxEcPoint.Font = new Font("Consolas", 8f);

            labelEcSignature.Text = "Подпись ECDSA (Base64):";
            labelEcSignature.Location = new Point(250, 680);
            labelEcSignature.AutoSize = true;

            textBoxEcSignature.Location = new Point(250, 700);
            textBoxEcSignature.Size = new Size(220, 50);
            textBoxEcSignature.Multiline = true;
            textBoxEcSignature.ScrollBars = ScrollBars.Vertical;
            textBoxEcSignature.Font = new Font("Consolas", 8f);

            buttonGenEcKeys.Text = "EC-ключи";
            buttonGenEcKeys.Location = new Point(20, 760);
            buttonGenEcKeys.Size = new Size(110, 35);
            buttonGenEcKeys.Click += (s, e) => GenerateEcKeys();

            buttonEcSign.Text = "EC-подписать";
            buttonEcSign.Location = new Point(140, 760);
            buttonEcSign.Size = new Size(120, 35);
            buttonEcSign.Click += (s, e) => EcSignInput();

            buttonEcVerify.Text = "EC-проверить";
            buttonEcVerify.Location = new Point(270, 760);
            buttonEcVerify.Size = new Size(120, 35);
            buttonEcVerify.Click += (s, e) => EcVerifyInput();

            // ================= MainForm =================

            ClientSize = new Size(484, 815);
            Text = "Шифратор сообщений";
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;

            Controls.Add(labelAlgorithm);
            Controls.Add(comboBoxAlgorithm);
            Controls.Add(labelKey);
            Controls.Add(textBoxKey);
            Controls.Add(labelInput);
            Controls.Add(textBoxInput);
            Controls.Add(labelOutput);
            Controls.Add(textBoxOutput);
            Controls.Add(buttonEncrypt);
            Controls.Add(buttonDecrypt);
            Controls.Add(buttonHash);
            Controls.Add(buttonClear);

            Controls.Add(labelRsaKeys);
            Controls.Add(textBoxPublicKey);
            Controls.Add(textBoxPrivateKey);
            Controls.Add(labelSignature);
            Controls.Add(textBoxSignature);
            Controls.Add(buttonGenKeys);
            Controls.Add(buttonSign);
            Controls.Add(buttonVerify);
            Controls.Add(buttonRsaEncrypt);
            Controls.Add(buttonRsaDecrypt);

            Controls.Add(labelEcKeys);
            Controls.Add(textBoxEcPublicKey);
            Controls.Add(textBoxEcPrivateKey);
            Controls.Add(labelEcPoint);
            Controls.Add(textBoxEcPoint);
            Controls.Add(labelEcSignature);
            Controls.Add(textBoxEcSignature);
            Controls.Add(buttonGenEcKeys);
            Controls.Add(buttonEcSign);
            Controls.Add(buttonEcVerify);

            ResumeLayout(false);
        }

        // ================= Хэш =================

        private void ComputeHash()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите текст для хэширования.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            textBoxOutput.Text = crypto.HashSha256(textBoxInput.Text);
        }

        // ================= Симметричное шифрование (включая ChaCha20) =================

        private void Process(bool encrypt)
        {
            string input = textBoxInput.Text;
            if (string.IsNullOrEmpty(input))
            {
                MessageBox.Show("Введите текст для обработки.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string key = textBoxKey.Text;
            if (string.IsNullOrEmpty(key))
            {
                MessageBox.Show("Введите ключ.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int idx = comboBoxAlgorithm.SelectedIndex;

            try
            {
                if (idx == 3)
                {
                    textBoxOutput.Text = encrypt
                        ? crypto.EncryptChaCha20(input, key)
                        : crypto.DecryptChaCha20(input, key);
                }
                else
                {
                    var alg = (CipherAlgorithm)idx;
                    textBoxOutput.Text = encrypt
                        ? crypto.Encrypt(alg, input, key)
                        : crypto.Decrypt(alg, input, key);
                }
            }
            catch (FormatException)
            {
                MessageBox.Show("Шифртекст должен быть в формате Base64.",
                    "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (CryptographicException ex)
            {
                MessageBox.Show(ex.Message,
                    "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка при обработке: " + ex.Message,
                    "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ================= RSA: ключи, подпись, шифрование =================

        private void GenerateKeys()
        {
            try
            {
                var (pub, priv) = crypto.GenerateSigningKeyPair();
                textBoxPublicKey.Text = pub;
                textBoxPrivateKey.Text = priv;
                textBoxSignature.Text = "";
                MessageBox.Show("RSA-ключи сгенерированы.", "Готово",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка генерации ключей: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void SignInput()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите текст для подписи.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxPrivateKey.Text))
            {
                MessageBox.Show("Сначала сгенерируйте ключи.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                textBoxSignature.Text = crypto.SignData(
                    textBoxInput.Text, textBoxPrivateKey.Text);
                textBoxOutput.Text = "Данные подписаны (RSA). Подпись — в поле «Подпись RSA».";
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка подписи: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void VerifyInput()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите текст для проверки.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxSignature.Text))
            {
                MessageBox.Show("Нет подписи для проверки.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxPublicKey.Text))
            {
                MessageBox.Show("Нет публичного ключа.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                bool ok = crypto.VerifySignature(
                    textBoxInput.Text,
                    textBoxSignature.Text,
                    textBoxPublicKey.Text);

                textBoxOutput.Text = ok
                    ? "? Подпись RSA ВЕРНА. Данные не изменялись."
                    : "? Подпись RSA НЕВЕРНА. Данные изменены или ключ не тот.";
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка проверки: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RsaEncryptInput()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите текст для RSA-шифрования.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxPublicKey.Text))
            {
                MessageBox.Show("Сначала сгенерируйте ключи.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                textBoxOutput.Text = crypto.EncryptAsymmetric(
                    textBoxInput.Text, textBoxPublicKey.Text);
            }
            catch (CryptographicException)
            {
                MessageBox.Show(
                    "RSA не может зашифровать такой объём данных.\n" +
                    "Максимум ~190 байт для ключа 2048 бит с OAEP-SHA256.\n" +
                    "Для длинных данных нужна гибридная схема RSA+AES.",
                    "Ограничение RSA", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка RSA-шифрования: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RsaDecryptInput()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите Base64-шифртекст для расшифрования.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxPrivateKey.Text))
            {
                MessageBox.Show("Нет приватного ключа.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                textBoxOutput.Text = crypto.DecryptAsymmetric(
                    textBoxInput.Text, textBoxPrivateKey.Text);
            }
            catch (FormatException)
            {
                MessageBox.Show("Шифртекст должен быть в формате Base64.", "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (CryptographicException)
            {
                MessageBox.Show("Не удалось расшифровать. Неверный ключ или данные повреждены.",
                    "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка RSA-расшифрования: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ================= ECDSA (эллиптическая кривая) =================

        private void GenerateEcKeys()
        {
            try
            {
                var (pub, priv) = crypto.GenerateEcdsaKeyPair();
                textBoxEcPublicKey.Text = pub;
                textBoxEcPrivateKey.Text = priv;
                textBoxEcSignature.Text = "";
                textBoxEcPoint.Text = "";

                // Показать точку на кривой (проверка уравнения y^2 = x^3 - 3x + b mod p).
                try
                {
                    textBoxEcPoint.Text = crypto.GetEcdsaPublicPointHex(pub);
                }
                catch (CryptographicException)
                {
                    textBoxEcPoint.Text = "Точка не лежит на кривой!";
                }

                MessageBox.Show("EC-ключи (P-256) сгенерированы.", "Готово",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка генерации EC-ключей: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void EcSignInput()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите текст для EC-подписи.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxEcPrivateKey.Text))
            {
                MessageBox.Show("Сначала сгенерируйте EC-ключи.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                textBoxEcSignature.Text = crypto.SignDataEcdsa(
                    textBoxInput.Text, textBoxEcPrivateKey.Text);
                textBoxOutput.Text = "Данные подписаны (ECDSA P-256). Подпись — в поле «Подпись ECDSA».";
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка EC-подписи: " + ex.Message, "Ошибка",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void EcVerifyInput()
        {
            if (string.IsNullOrEmpty(textBoxInput.Text))
            {
                MessageBox.Show("Введите текст для проверки.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxEcSignature.Text))
            {
                MessageBox.Show("Нет EC-подписи для проверки.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(textBoxEcPublicKey.Text))
            {
                MessageBox.Show("Нет EC-публичного ключа.", "Внимание",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                bool ok = crypto.VerifySignatureEcdsa(
                    textBoxInput.Text,
                    textBoxEcSignature.Text,
                    textBoxEcPublicKey.Text);

                textBoxOutput.Text = ok
                    ? "? EC-подпись ВЕРНА (точка на кривой P-256, подпись сходится)."
                    : "? EC-подпись НЕВЕРНА. Данные изменены или ключ не тот.";
            }
            catch (CryptographicException ex)
            {
                MessageBox.Show("Ошибка проверки EC: " + ex.Message,
                    "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка проверки EC: " + ex.Message,
                    "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}