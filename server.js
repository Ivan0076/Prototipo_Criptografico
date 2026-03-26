const express = require("express");
const crypto = require("crypto");
const app = express();
app.use(express.json());
app.use(express.static("public"));

// Generar par de claves RSA
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
});

// Endpoint para cifrar
app.post("/encrypt", (req, res) => {
  const { message } = req.body;

  // 1. Generar clave AES
  const aesKey = crypto.randomBytes(32); // 256 bits
  const iv = crypto.randomBytes(16);

  // 2. Cifrar mensaje con AES
  const cipher = crypto.createCipheriv("aes-256-cbc", aesKey, iv);
  let encryptedMessage = cipher.update(message, "utf8", "base64");
  encryptedMessage += cipher.final("base64");

  // 3. Cifrar clave AES con RSA
  const encryptedKey = crypto.publicEncrypt(publicKey, aesKey);

  res.json({
    encryptedMessage,
    encryptedKey: encryptedKey.toString("base64"),
    iv: iv.toString("base64"),
  });
});

// Endpoint para descifrar
app.post("/decrypt", (req, res) => {
  const { encryptedMessage, encryptedKey, iv } = req.body;

  // 4. Descifrar clave AES con RSA
  const aesKey = crypto.privateDecrypt(
    privateKey,
    Buffer.from(encryptedKey, "base64")
  );

  // 5. Descifrar mensaje con AES
  const decipher = crypto.createDecipheriv(
    "aes-256-cbc",
    aesKey,
    Buffer.from(iv, "base64")
  );
  let decryptedMessage = decipher.update(encryptedMessage, "base64", "utf8");
  decryptedMessage += decipher.final("utf8");

  res.json({ decryptedMessage });
});

app.listen(3000, () => {
  console.log("Servidor corriendo en http://localhost:3000");
});
