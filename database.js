
/*
 * Run Performance Analyzer
 * Module de stockage local et de chiffrement
 *
 * Version initiale : 1.0
 * Stockage : IndexedDB
 * Chiffrement : AES-256-GCM
 */

const DB_NAME = "run-performance-analyzer";
const DB_VERSION = 1;

const RECORDS_STORE = "records";
const KEYS_STORE = "keys";

// Vérifie que le navigateur dispose des fonctions cryptographiques.
function checkCryptoSupport() {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new Error(
      "Le chiffrement nécessite un navigateur compatible et une connexion sécurisée HTTPS."
    );
  }
}

// Ouvre ou crée la base de données.
export function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;

      if (!db.objectStoreNames.contains(RECORDS_STORE)) {
        db.createObjectStore(RECORDS_STORE, {
          keyPath: "id"
        });
      }

      if (!db.objectStoreNames.contains(KEYS_STORE)) {
        db.createObjectStore(KEYS_STORE, {
          keyPath: "id"
        });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// Crée une clé AES-256 si aucune clé n'existe.
export async function getEncryptionKey() {
  checkCryptoSupport();

  const db = await openDatabase();

  try {
    const existingKey = await new Promise((resolve, reject) => {
      const transaction = db.transaction(KEYS_STORE, "readonly");
      const request = transaction.objectStore(KEYS_STORE).get("main");

      request.onsuccess = () => resolve(request.result?.key || null);
      request.onerror = () => reject(request.error);
    });

    if (existingKey) {
      return existingKey;
    }

    const newKey = await crypto.subtle.generateKey(
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );

    await new Promise((resolve, reject) => {
      const transaction = db.transaction(KEYS_STORE, "readwrite");
      const store = transaction.objectStore(KEYS_STORE);

      const request = store.add({
        id: "main",
        key: newKey
      });

      request.onsuccess = () => resolve();
      request.onerror = () => reject(request.error);
      transaction.onabort = () =>
        reject(transaction.error || new Error("Échec du stockage de la clé."));
    });

    return newKey;
  } finally {
    db.close();
  }
}

// Chiffre une donnée JavaScript.
export async function encryptData(data) {
  checkCryptoSupport();

  const key = await getEncryptionKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encodedData = new TextEncoder().encode(
    JSON.stringify(data)
  );

  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv
    },
    key,
    encodedData
  );

  return {
    iv: Array.from(iv),
    ciphertext: Array.from(new Uint8Array(encrypted))
  };
}

// Déchiffre une donnée précédemment chiffrée.
export async function decryptData(encryptedData) {
  checkCryptoSupport();

  const key = await getEncryptionKey();

  const decrypted = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new Uint8Array(encryptedData.iv)
    },
    key,
    new Uint8Array(encryptedData.ciphertext)
  );

  const decodedData = new TextDecoder().decode(decrypted);

  return JSON.parse(decodedData);
}

// Enregistre une donnée chiffrée dans IndexedDB.
export async function saveRecord(data) {
  const encryptedData = await encryptData(data);
  const db = await openDatabase();

  const id = crypto.randomUUID();

  try {
    await new Promise((resolve, reject) => {
      const transaction = db.transaction(RECORDS_STORE, "readwrite");

      transaction.objectStore(RECORDS_STORE).add({
        id,
        ...encryptedData
      });

      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () =>
        reject(transaction.error || new Error("Échec de l'enregistrement."));
    });

    return id;
  } finally {
    db.close();
  }
}

// Récupère et déchiffre une donnée par son identifiant.
export async function getRecord(id) {
  const db = await openDatabase();

  try {
    const record = await new Promise((resolve, reject) => {
      const transaction = db.transaction(RECORDS_STORE, "readonly");
      const request = transaction.objectStore(RECORDS_STORE).get(id);

      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);
    });

    if (!record) return null;

    return await decryptData(record);
  } finally {
    db.close();
  }
}

// Liste les identifiants des données enregistrées.
export async function listRecordIds() {
  const db = await openDatabase();

  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction(RECORDS_STORE, "readonly");
      const request = transaction.objectStore(RECORDS_STORE).getAllKeys();

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

// Supprime une donnée.
export async function deleteRecord(id) {
  const db = await openDatabase();

  try {
    await new Promise((resolve, reject) => {
      const transaction = db.transaction(RECORDS_STORE, "readwrite");

      transaction.objectStore(RECORDS_STORE).delete(id);

      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () =>
        reject(transaction.error || new Error("Échec de la suppression."));
    });
  } finally {
    db.close();
  }
}
