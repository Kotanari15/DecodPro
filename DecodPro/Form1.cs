using System;
using System.Drawing;
using System.Security.Cryptography;
using System.Windows.Forms;

namespace DecodPro
{
    public class MainForm : Form
    {
        private readonly CryptoEngine crypto = new CryptoEngine();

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

        public MainForm()
        {
            InitializeComponent();
        }

        private void InitializeComponent()
        {
            SuspendLayout();

            // labelAlgorithm
            labelAlgorithm.Text = "Алгоритм:";
            labelAlgorithm.Location = new Point(20, 20);
            labelAlgorithm.AutoSize = true;

            // comboBoxAlgorithm (порядок соответствует enum CipherAlgorithm)
            comboBoxAlgorithm.Location = new Point(120, 17);
            comboBoxAlgorithm.Width = 200;
            comboBoxAlgorithm.DropDownStyle = ComboBoxStyle.DropDownList;
            comboBoxAlgorithm.Items.AddRange(new object[] { "Feistel-CBC", "Feistel-ECB", "SPN-ECB" });
            comboBoxAlgorithm.SelectedIndex = 0;

            // labelKey
            labelKey.Text = "Ключ (пароль):";
            labelKey.Location = new Point(20, 55);
            labelKey.AutoSize = true;

            // textBoxKey
            textBoxKey.Location = new Point(180, 52);
            textBoxKey.Width = 140;
            textBoxKey.Text = "secret";

            // labelInput
            labelInput.Text = "Исходный текст:";
            labelInput.Location = new Point(20, 90);
            labelInput.AutoSize = true;

            // textBoxInput
            textBoxInput.Location = new Point(20, 110);
            textBoxInput.Size = new Size(440, 80);
            textBoxInput.Multiline = true;
            textBoxInput.ScrollBars = ScrollBars.Vertical;

            // labelOutput
            labelOutput.Text = "Результат:";
            labelOutput.Location = new Point(20, 200);
            labelOutput.AutoSize = true;

            // textBoxOutput
            textBoxOutput.Location = new Point(20, 220);
            textBoxOutput.Size = new Size(440, 80);
            textBoxOutput.Multiline = true;
            textBoxOutput.ScrollBars = ScrollBars.Vertical;
            textBoxOutput.ReadOnly = true;

            // buttonEncrypt
            buttonEncrypt.Text = "Зашифровать";
            buttonEncrypt.Location = new Point(20, 320);
            buttonEncrypt.Size = new Size(100, 35);
            buttonEncrypt.Click += (s, e) => Process(encrypt: true);

            // buttonDecrypt
            buttonDecrypt.Text = "Расшифровать";
            buttonDecrypt.Location = new Point(130, 320);
            buttonDecrypt.Size = new Size(100, 35);
            buttonDecrypt.Click += (s, e) => Process(encrypt: false);

            // buttonHash
            buttonHash.Text = "SHA-256";
            buttonHash.Location = new Point(240, 320);
            buttonHash.Size = new Size(100, 35);
            buttonHash.Click += (s, e) => ComputeHash();

            // buttonClear
            buttonClear.Text = "Очистить";
            buttonClear.Location = new Point(350, 320);
            buttonClear.Size = new Size(110, 35);
            buttonClear.Click += (s, e) =>
            {
                textBoxInput.Text = "";
                textBoxOutput.Text = "";
            };

            // MainForm
            ClientSize = new Size(484, 375);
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

            ResumeLayout(false);
        }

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

            var alg = (CipherAlgorithm)comboBoxAlgorithm.SelectedIndex;

            try
            {
                textBoxOutput.Text = encrypt
                    ? crypto.Encrypt(alg, input, key)
                    : crypto.Decrypt(alg, input, key);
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
    }
}