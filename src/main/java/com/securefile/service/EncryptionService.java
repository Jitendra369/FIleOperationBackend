package com.securefile.service;


import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.Serial;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

@Service
public class EncryptionService {
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final int IV_LENGTH = 16;

    /**
     * Encrypt file data using AES encryption
     */
    public EncryptionResult encryptData(byte[] data, String passkey) throws Exception {
        // Generate secret key from passkey
        SecretKey secretKey = generateKeyFromPasskey(passkey);

        // Generate random IV
        byte[] iv = generateIV();
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        // Initialize cipher for encryption
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivSpec);

        // Encrypt the data
        byte[] encryptedData = cipher.doFinal(data);

        // Combine IV and encrypted data
        byte[] combined = new byte[IV_LENGTH + encryptedData.length];
        System.arraycopy(iv, 0, combined, 0, IV_LENGTH);
        System.arraycopy(encryptedData, 0, combined, IV_LENGTH, encryptedData.length);

        return new EncryptionResult(combined, Base64.getEncoder().encodeToString(combined));
    }

    /**
     * Decrypt file data using AES decryption
     */
    public byte[] decryptData(byte[] encryptedData, String passkey) throws Exception {
        if (encryptedData.length < IV_LENGTH) {
            throw new IllegalArgumentException("Invalid encrypted data format");
        }

        // Extract IV and encrypted data
        byte[] iv = Arrays.copyOfRange(encryptedData, 0, IV_LENGTH);
        byte[] cipherText = Arrays.copyOfRange(encryptedData, IV_LENGTH, encryptedData.length);

        // Generate secret key from passkey
        SecretKey secretKey = generateKeyFromPasskey(passkey);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        // Initialize cipher for decryption
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, ivSpec);

        // Decrypt the data
        return cipher.doFinal(cipherText);
    }

    /**
     * Generate AES key from passkey using SHA-256
     */
    private SecretKey generateKeyFromPasskey(String passkey) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] keyBytes = digest.digest(passkey.getBytes("UTF-8"));
        return new SecretKeySpec(keyBytes, ALGORITHM);
    }

    /**
     * Generate random IV for AES CBC mode
     */
    private byte[] generateIV() {
        byte[] iv = new byte[IV_LENGTH];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    /**
     * Validate passkey strength
     */
    public boolean isValidPasskey(String passkey) {
        return passkey != null &&
                passkey.length() >= 8 &&
                passkey.matches(".*[A-Z].*") &&
                passkey.matches(".*[a-z].*") &&
                passkey.matches(".*\\d.*");
    }

    /**
     * Result class for encryption operation
     */
    public static class EncryptionResult {
        private final byte[] encryptedBytes;
        private final String base64Encoded;

        public EncryptionResult(byte[] encryptedBytes, String base64Encoded) {
            this.encryptedBytes = encryptedBytes;
            this.base64Encoded = base64Encoded;
        }

        public byte[] getEncryptedBytes() { return encryptedBytes; }
        public String getBase64Encoded() { return base64Encoded; }
    }
}
