package demo;

import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;

/**
 * Lớp WPA3FullDemo quản lý các hoạt động liên quan đến khóa, mã hóa, 
 * và "giao tiếp" giữa AP và Client (giả lập).
 */
public class WPA3FullDemo {
    // Mật khẩu Wi-Fi của AP (cố định)
    public static final String AP_PASSWORD = "Hutech@123";

    // AP keypair dài hạn (không thật sự dùng cho ECDH ephemeral, 
    // nhưng ta vẫn giữ để mô phỏng "public key" AP).
    private static KeyPair apKeyPair;

    // Salt & IV AP (chủ yếu demo)
    private static byte[] apSalt;
    private static byte[] apIV;

    // Danh sách Session Key cho mỗi Client ephemeralPublicKey
    private static Map<String, SecretKey> clientSessionKeys = new HashMap<>();

    // Danh sách ClientForm (dựa trên ephemeralPublicKey)
    private static Map<String, ClientForm> clientForms = new HashMap<>();

    // Tham chiếu đến APForm (1 AP)
    public static APForm apFormInstance;
    // Tham chiếu đến ClientForm (demo 1-1)
    public static ClientForm clientFormInstance;

    // Khối static: tạo "dài hạn" cho AP + salt, iv
    static {
        try {
            apKeyPair = generateECKeyPair(); // "long-term" key
            apSalt = new byte[16];
            new SecureRandom().nextBytes(apSalt);

            apIV = generateNonce();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // Getter
    public static KeyPair getApKeyPair() { return apKeyPair; }
    public static byte[] getApSalt() { return apSalt; }
    public static byte[] getApIV() { return apIV; }

    // Lưu Session Key (theo ephemeralPublicKey)
    public static void addClientSessionKey(String clientPubKeyBase64, SecretKey sessionKey) {
        clientSessionKeys.put(clientPubKeyBase64, sessionKey);
    }
    public static SecretKey getClientSessionKey(String clientPubKeyBase64) {
        return clientSessionKeys.get(clientPubKeyBase64);
    }

    // Đăng ký ClientForm
    public static void registerClientForm(String clientPubKeyBase64, ClientForm form) {
        clientForms.put(clientPubKeyBase64, form);
    }
    public static ClientForm getClientFormInstance(String clientPubKeyBase64) {
        return clientForms.get(clientPubKeyBase64);
    }

    // Sinh cặp khóa EC (dài hạn) => AP xài
    public static KeyPair generateECKeyPair() throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");
        kpg.initialize(spec);
        return kpg.generateKeyPair();
    }

    // Sinh cặp khóa ephemeral random => Client / AP xài
    public static KeyPair generateEphemeralKeyPair() throws Exception {
        SecureRandom sr = SecureRandom.getInstanceStrong();
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");
        kpg.initialize(spec, sr);
        return kpg.generateKeyPair();
    }

    // Tạo sharedSecret (ECDH) => param: 
    //   ownKeyPair chỉ để reference, 
    //   ownPrivateKey => 
    //   peerPublicKeyEncoded => 
    public static byte[] generateSharedSecret(KeyPair ownKeyPair, PrivateKey ownPrivateKey, byte[] peerPubEncoded)
        throws Exception 
    {
        KeyFactory kf = KeyFactory.getInstance("EC");
        PublicKey peerPub = kf.generatePublic(new X509EncodedKeySpec(peerPubEncoded));

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(ownPrivateKey);
        ka.doPhase(peerPub, true);
        return ka.generateSecret();
    }

    // Derive session key = PBKDF2(sharedSecret + salt, password)
    public static SecretKey deriveSessionKey(byte[] sharedSecret, String password, byte[] salt) throws Exception {
        // Kết hợp salt + sharedSecret => combined
        byte[] combined = new byte[salt.length + sharedSecret.length];
        System.arraycopy(salt, 0, combined, 0, salt.length);
        System.arraycopy(sharedSecret, 0, combined, salt.length, sharedSecret.length);

        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), combined, 10000, 256);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] derived = skf.generateSecret(spec).getEncoded();
        return new SecretKeySpec(derived, "AES");
    }

    // Sinh nonce (IV) 12 byte
    public static byte[] generateNonce() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        return iv;
    }

    // AES-GCM encrypt
    public static String encrypt(String plaintext, SecretKey sk, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.ENCRYPT_MODE, sk, spec);
        byte[] cipherBytes = cipher.doFinal(plaintext.getBytes("UTF-8"));
        return Base64.getEncoder().encodeToString(cipherBytes);
    }

    // AES-GCM decrypt
    public static String decrypt(String ciphertextBase64, SecretKey sk, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.DECRYPT_MODE, sk, spec);

        byte[] decoded = Base64.getDecoder().decode(ciphertextBase64);
        byte[] plainBytes = cipher.doFinal(decoded);
        return new String(plainBytes, "UTF-8");
    }

    // HMAC
    public static String computeMAC(String message, SecretKey sk) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(sk);
        byte[] macBytes = mac.doFinal(message.getBytes("UTF-8"));
        return Base64.getEncoder().encodeToString(macBytes);
    }

    // ===== "Giao tiếp" demo =====
    // 1) Client -> AP: gửi ephemeralPubKey
    public synchronized static void sendCommitmentFromClientToAP(String clientCommitment) {
        if (apFormInstance != null) {
            apFormInstance.receiveClientCommitment(clientCommitment);
        }
    }
    // 2) AP -> Client: gửi ephemeralPubKey
    public synchronized static void sendCommitmentFromAPToClient(String apCommitment) {
        if (clientFormInstance != null) {
            clientFormInstance.receiveAPCommitment(apCommitment);
        }
    }

    // 3) Client -> AP: gửi HMAC
    public synchronized static void sendMACFromClientToAP(String clientPubKey, String mac) {
        if (apFormInstance != null) {
            apFormInstance.receiveClientHMAC(clientPubKey, mac);
        }
    }
    // 4) AP -> Client: gửi HMAC
    public synchronized static void sendMACFromAPToClient(String clientPubKey, String mac) {
        ClientForm cform = getClientFormInstance(clientPubKey);
        if (cform != null) {
            cform.receiveAPMAC(mac);
        }
    }

    // 5) Client -> AP: gửi data
    public synchronized static void sendDataToAP(String clientPubKey, String encryptedData) {
        if (apFormInstance != null) {
            apFormInstance.receiveEncryptedData(clientPubKey, encryptedData);
        }
    }
    // 6) AP -> Client: gửi data
    public synchronized static void sendDataToClient(String clientPubKey, String encryptedData) {
        ClientForm cform = getClientFormInstance(clientPubKey);
        if (cform != null) {
            cform.receiveEncryptedData(encryptedData);
        }
    }

    // Setter APForm & ClientForm
    public static void setAPFormInstance(APForm form) {
        apFormInstance = form;
    }
    public static void setClientFormInstance(ClientForm form) {
        clientFormInstance = form;
    }
}

