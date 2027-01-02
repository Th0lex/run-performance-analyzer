
/*
 * Run Performance Analyzer
 * Stockage local et chiffrement
 *
 * Version : 1.1
 * Stockage : IndexedDB
 * Chiffrement : AES-256-GCM
 */

const DB_NAME = "run-performance-analyzer";
const DB_VERSION = 1;

const RECORDS_STORE = "records";
const KEYS_STORE = "keys";

function checkCryptoSupport() {
  if (
    !globalThis.crypto?.subtle ||
    !globalThis.crypto?.getRandomValues
  ) {
    throw new Error(
      "Le chiffrement nécessite un navigateur compatible et une connexion HTTPS."
    );
  }
}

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

    request.onsuccess = () => {
      const db = request.result;

      db.onversionchange = () => db.close();

      resolve(db);
    };

    request.onerror = () => reject(request.error);
  });
}

// Récupère une clé existante sans en créer une nouvelle.
export async function loadEncryptionKey() {
  checkCryptoSupport();

  const db = await openDatabase();

  try {
    const key = await new Promise((resolve, reject) => {
      const transaction = db.transaction(KEYS_STORE, "readonly");
      const request = transaction.objectStore(KEYS_STORE).get("main");

      request.onsuccess = () => {
        resolve(request.result?.key || null);
      };

      request.onerror = () => reject(request.error);
    });

    if (!key) {
      throw new Error(
        "Clé de chiffrement introuvable. Aucune nouvelle clé n'a été créée. Les données existantes doivent être récupérées avant toute initialisation."
      );
    }

    return key;
  } finally {
    db.close();
  }
}

// Crée une clé uniquement si aucune clé n'existe.
// En cas de création concurrente, récupère la clé effectivement enregistrée.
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

    if (existingKey) return existingKey;

    const newKey = await crypto.subtle.generateKey(
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );

    try {
      await new Promise((resolve, reject) => {
        const transaction = db.transaction(KEYS_STORE, "readwrite");

        transaction.objectStore(KEYS_STORE).add({
          id: "main",
          key: newKey
        });

        transaction.oncomplete = () => resolve();
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(
          transaction.error || new Error("Échec de création de la clé.")
        );
      });

      return newKey;
    } catch (error) {
      // Un autre appel a peut-être enregistré la clé entre-temps.
      const storedKey = await new Promise((resolve, reject) => {
        const transaction = db.transaction(KEYS_STORE, "readonly");
        const request = transaction.objectStore(KEYS_STORE).get("main");

        request.onsuccess = () => resolve(request.result?.key || null);
        request.onerror = () => reject(request.error);
      });

      if (storedKey) return storedKey;
      throw error;
    }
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

// Déchiffre uniquement avec une clé déjà existante.
export async function decryptData(encryptedData) {
  checkCryptoSupport();

  if (
    !encryptedData ||
    !Array.isArray(encryptedData.iv) ||
    !Array.isArray(encryptedData.ciphertext)
  ) {
    throw new Error("Données chiffrées invalides.");
  }

  const key = await loadEncryptionKey();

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

// Enregistre une donnée chiffrée.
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

      transaction.onabort = () => {
        reject(
          transaction.error ||
          new Error("Échec de l'enregistrement.")
        );
      };
    });

    return id;
  } finally {
    db.close();
  }
}

// Récupère et déchiffre une donnée.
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

      transaction.onabort = () => {
        reject(
          transaction.error ||
          new Error("Échec de la suppression.")
        );
      };
    });
  } finally {
    db.close();
  }
}
