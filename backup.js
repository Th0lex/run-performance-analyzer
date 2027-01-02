
/*
 * Run Performance Analyzer
 * Module de sauvegarde chiffrée
 *
 * Version : 1.0
 * Chiffrement : AES-256-GCM
 * Dérivation : PBKDF2 / SHA-256
 */

import {
  listRecordIds,
  getRecord
} from "./database.js";

const BACKUP_FORMAT = "run-performance-analyzer-backup";
const BACKUP_VERSION = 1;
const PBKDF2_ITERATIONS = 600000;

// Vérifie les capacités cryptographiques.
function checkSupport() {
  if (
    !globalThis.crypto?.subtle ||
    !globalThis.crypto?.getRandomValues
  ) {
    throw new Error(
      "Le navigateur ne permet pas le chiffrement nécessaire."
    );
  }
}

// Convertit des octets en Base64.
function toBase64(bytes) {
  let binary = "";

  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }

  return btoa(binary);
}

// Dérive une clé de chiffrement depuis le mot de passe.
async function deriveBackupKey(password, salt) {
  const passwordKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    passwordKey,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

// Récupère toutes les données déchiffrées.
async function collectRecords() {
  const ids = await listRecordIds();
  const records = [];

  for (const id of ids) {
    const data = await getRecord(id);

    if (data === null) {
      throw new Error(
        "Une donnée enregistrée est introuvable. Sauvegarde interrompue."
      );
    }

    records.push({
      id,
      data
    });
  }

  return records;
}

// Crée un fichier de sauvegarde chiffré.
export async function createBackupFile(password) {
  checkSupport();

  if (
    typeof password !== "string" ||
    password.length < 12
  ) {
    throw new Error(
      "Le mot de passe doit contenir au moins 12 caractères."
    );
  }

  const records = await collectRecords();

  const payload = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    createdAt: new Date().toISOString(),
    recordCount: records.length,
    records
  };

  const salt = crypto.getRandomValues(
    new Uint8Array(16)
  );

  const iv = crypto.getRandomValues(
    new Uint8Array(12)
  );

  const key = await deriveBackupKey(password, salt);

  const encodedPayload = new TextEncoder().encode(
    JSON.stringify(payload)
  );
  const encryptionMetadata = {
    algorithm: "AES-256-GCM",
    kdf: "PBKDF2-SHA-256",
    iterations: PBKDF2_ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv)
  };

  const additionalData = new TextEncoder().encode(
    JSON.stringify({
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION,
      encryption: encryptionMetadata
    })
  );
  const encrypted = await crypto.subtle.encrypt(
    {
  name: "AES-GCM",
  iv,
  additionalData
    },
    key,
    encodedPayload
  );

  const backup = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    encryption: encryptionMetadata,
    ciphertext: toBase64(
      new Uint8Array(encrypted)
    )
  };

  return new Blob(
    [JSON.stringify(backup)],
    {
      type: "application/json"
    }
  );
}

// Télécharge le fichier de sauvegarde.
export async function downloadBackup(password) {
  const blob = await createBackupFile(password);

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  const date = new Date()
    .toISOString()
    .slice(0, 10);

  link.href = url;
  link.download = `run-analyzer-backup-${date}.json`;

  document.body.appendChild(link);
  link.click();
  link.remove();

  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 1000);

  return true;
}
