package org.jahia.modules.upa.mfa.totp;

import org.jahia.settings.SettingsBean;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.metatype.annotations.AttributeDefinition;
import org.osgi.service.metatype.annotations.AttributeType;
import org.osgi.service.metatype.annotations.Designate;
import org.osgi.service.metatype.annotations.ObjectClassDefinition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Encrypts the TOTP shared secret at rest with AES-GCM.
 * <p>
 * A TOTP secret cannot be hashed (verification must recompute codes from it), so it is
 * encrypted instead. The encryption key is resolved, in order:
 * <ol>
 *   <li>the Karaf configuration property {@code secret.encryption.key} (PID
 *       {@code org.jahia.modules.totp}) — a Base64-encoded 256-bit key supplied by the
 *       operator; or</li>
 *   <li>an auto-generated key persisted to {@code <jahiaVarDir>/mfa-factors/secret.key}
 *       — which lives on the filesystem, <b>outside the JCR datastore</b>, so a database or
 *       JCR backup leak no longer discloses the secrets. The pre-rename
 *       {@code <jahiaVarDir>/mfa-totp-factor/secret.key} location is read as a LEGACY fallback
 *       only (never written) so keys created before the rename keep decrypting.</li>
 * </ol>
 * Stored format: {@code v1:<base64(iv)>:<base64(ciphertext||tag)>}. Values that do not carry
 * the {@code v1:} prefix are treated as legacy plaintext (Base32) and returned as-is, so
 * pre-existing enrollments keep working; they are transparently re-encrypted on the next write.
 * <p>
 * <b>Fail-closed key resolution.</b> Every node must encrypt with the SAME key, or a secret
 * enrolled on one node cannot be decrypted on another. So a node never silently swaps in a key of
 * its own when the shared one is not usable; it keeps no key, and {@link #encrypt}/{@link #decrypt}
 * fail with an explicit message until the configuration is fixed:
 * <ul>
 *   <li>a configured value still wrapped in {@code ENC(...)} (encrypted with the OSGi Configurations
 *       Manager, delivered before the manager's decrypting plugin was registered) is waited for:
 *       the manager delivers the configuration again, decrypted, once it starts ({@code @Modified});</li>
 *   <li>a configured value that is not a Base64 AES key is rejected (no fallback to the key file);</li>
 *   <li>in a cluster with no configured key, an existing key file is still used (with a warning),
 *       but a new one is never generated: each node has its own var directory on most clusters,
 *       so each node would generate a different key.</li>
 * </ul>
 */
@Component(service = TotpSecretCipher.class, immediate = true, configurationPid = TotpSecretCipher.PID)
@Designate(ocd = TotpSecretCipher.Config.class)
public class TotpSecretCipher {

    static final String PID = "org.jahia.modules.totp";

    /**
     * Metatype of the PID. {@link AttributeType#PASSWORD} makes the OSGi Configurations Manager
     * (1.3.0+) mask the value and offer it encrypted ({@code ENC(...)}); its configuration plugin
     * then delivers it decrypted to {@link #activate}.
     */
    @ObjectClassDefinition(name = "MFA factors - TOTP",
            description = "TOTP factor configuration (secret encryption).")
    public @interface Config {
        @AttributeDefinition(name = "Secret encryption key", type = AttributeType.PASSWORD, required = false,
                description = "Base64-encoded 256-bit AES key that encrypts TOTP secrets at rest. Mandatory on a "
                        + "cluster: every node must use the same key. Encrypt it with the OSGi Configurations "
                        + "Manager (1.3.0 or later).")
        String secret_encryption_key();
    }

    private static final Logger logger = LoggerFactory.getLogger(TotpSecretCipher.class);

    static final String PREFIX_V1 = "v1:";
    static final String CONFIG_KEY_PROPERTY = "secret.encryption.key";
    /** Envelope the OSGi Configurations Manager stores encrypted values in. */
    private static final String OCM_ENVELOPE_PREFIX = "ENC(";
    private static final String KEY_FILE_RELATIVE = "mfa-factors/secret.key";
    /**
     * Pre-rename key file location (when this module was {@code mfa-totp-factor}). Read as a
     * fallback so secrets encrypted before the rename keep decrypting; never written to.
     */
    private static final String LEGACY_KEY_FILE_RELATIVE = "mfa-totp-factor/secret.key";

    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_BITS = 256;
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicReference<SecretKey> key = new AtomicReference<>();

    @Activate
    @Modified
    public void activate(Map<String, Object> properties) {
        this.key.set(resolveKey(properties));
    }

    /**
     * Encrypt a Base32 secret. Returns the {@code v1:iv:ciphertext} envelope.
     */
    public String encrypt(String plaintextBase32) {
        if (plaintextBase32 == null) {
            return null;
        }
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, requireKey(), new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintextBase32.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            Base64.Encoder enc = Base64.getEncoder();
            return PREFIX_V1 + enc.encodeToString(iv) + ":" + enc.encodeToString(ciphertext);
        } catch (Exception e) {
            // Never log the plaintext.
            throw new IllegalStateException("Failed to encrypt TOTP secret", e);
        }
    }

    /**
     * Decrypt a stored value. If it is not in the {@code v1:} envelope it is assumed to be a
     * legacy plaintext Base32 secret and returned unchanged (backward compatibility).
     */
    public String decrypt(String stored) {
        if (stored == null) {
            return null;
        }
        if (!isEncrypted(stored)) {
            return stored; // legacy plaintext
        }
        try {
            String[] parts = stored.split(":", 3);
            if (parts.length != 3) {
                throw new IllegalArgumentException("Malformed encrypted secret envelope");
            }
            Base64.Decoder dec = Base64.getDecoder();
            byte[] iv = dec.decode(parts[1]);
            byte[] ciphertext = dec.decode(parts[2]);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, requireKey(), new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] plain = cipher.doFinal(ciphertext);
            return new String(plain, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to decrypt TOTP secret", e);
        }
    }

    /** True if the value carries the encryption envelope (i.e. is NOT legacy plaintext). */
    public boolean isEncrypted(String stored) {
        return stored != null && stored.startsWith(PREFIX_V1);
    }

    /**
     * The resolved key, or a clear failure when activation never completed (e.g. the component
     * was partially activated after a fatal key-resolution error). A bare NPE inside the cipher
     * init would be much harder for an operator to diagnose.
     */
    /** True once a usable key is loaded; false while the cipher fails closed. */
    public boolean isKeyAvailable() {
        return key.get() != null;
    }

    private SecretKey requireKey() {
        SecretKey k = key.get();
        if (k == null) {
            throw new IllegalStateException("TOTP secret encryption key is not available — check the "
                    + CONFIG_KEY_PROPERTY + " property (PID " + PID + ") and the errors logged by "
                    + TotpSecretCipher.class.getSimpleName() + " at activation");
        }
        return k;
    }

    /**
     * The key to use, or {@code null} to fail closed (the reason is logged). Never logs the key.
     */
    private SecretKey resolveKey(Map<String, Object> properties) {
        Object configured = properties == null ? null : properties.get(CONFIG_KEY_PROPERTY);
        String value = configured instanceof String ? ((String) configured).trim() : "";
        if (!value.isEmpty()) {
            return keyFromConfiguration(value);
        }
        return loadOrCreateKeyFile();
    }

    private static SecretKey keyFromConfiguration(String value) {
        if (value.startsWith(OCM_ENVELOPE_PREFIX)) {
            // Delivered before the OSGi Configurations Manager registered its decrypting plugin (the
            // usual case at startup). Falling back to the node-local key file here would encrypt new
            // enrollments with a key the other nodes do not have. The manager delivers the
            // configuration again, decrypted, once it starts, and @Modified picks it up.
            logger.warn("{} (PID {}) is still encrypted (ENC(...)); TOTP is unavailable until the OSGi "
                    + "Configurations Manager (1.3.0 or later) delivers it decrypted. If this message is not "
                    + "followed by \"TOTP secret encryption key loaded from Karaf configuration\", check that "
                    + "the manager is installed and started and that the value decrypts on this node.",
                    CONFIG_KEY_PROPERTY, PID);
            return null;
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            logger.error("{} (PID {}) is not valid Base64; TOTP is unavailable until it is fixed. The key file "
                    + "is deliberately NOT used instead: a configured key is the cluster-wide one.",
                    CONFIG_KEY_PROPERTY, PID);
            return null;
        }
        if (!isValidAesKeyLength(raw.length)) {
            logger.error("{} (PID {}) decodes to {} bytes; an AES key is 16, 24 or 32 bytes (32 recommended). "
                    + "TOTP is unavailable until it is fixed.", CONFIG_KEY_PROPERTY, PID, raw.length);
            return null;
        }
        logger.info("TOTP secret encryption key loaded from Karaf configuration");
        return new SecretKeySpec(raw, ALGORITHM);
    }

    private static boolean isValidAesKeyLength(int length) {
        return length == 16 || length == 24 || length == 32;
    }

    private synchronized SecretKey loadOrCreateKeyFile() {
        Path keyFile = resolveKeyFilePath();
        try {
            if (Files.exists(keyFile)) {
                warnIfNodeLocalKeyInCluster(keyFile);
                return readKeyFile(keyFile);
            }
            // Migration: adopt a key written under the pre-rename path so existing encrypted
            // secrets keep decrypting. We read it in place (don't move it) to stay cluster-safe.
            Path legacyKeyFile = Paths.get(varDiskPath(), LEGACY_KEY_FILE_RELATIVE);
            if (Files.exists(legacyKeyFile)) {
                logger.info("Using the legacy TOTP secret encryption key at {} (pre-rename location)", legacyKeyFile);
                warnIfNodeLocalKeyInCluster(legacyKeyFile);
                return readKeyFile(legacyKeyFile);
            }
            if (isClusterActivated()) {
                // Most clusters give each node its own var directory: generating here would give each
                // node its own key, and a secret enrolled on one node would not decrypt on the others.
                logger.error("No TOTP secret encryption key: this node is part of a cluster and {} (PID {}) is "
                        + "not set, so no key is generated (each node would generate a different one). TOTP "
                        + "is unavailable until the same key is configured for every node; generate one with "
                        + "`openssl rand -base64 32` and set it in org.jahia.modules.totp.cfg, encrypted with "
                        + "the OSGi Configurations Manager.", CONFIG_KEY_PROPERTY, PID);
                return null;
            }
            return generateAndPersistKey(keyFile);
        } catch (Exception e) {
            throw new IllegalStateException("Unable to load or create the TOTP secret encryption key at " + keyFile, e);
        }
    }

    private void warnIfNodeLocalKeyInCluster(Path keyFile) {
        if (isClusterActivated()) {
            logger.warn("This node is part of a cluster and uses the TOTP key file {}: every node must hold the "
                    + "same key, or secrets enrolled on one node do not decrypt on the others. Set {} (PID {}) "
                    + "to that key so the configuration carries it to every node.", keyFile, CONFIG_KEY_PROPERTY, PID);
        }
    }

    /** Overridable for tests: whether Jahia runs as a cluster. */
    boolean isClusterActivated() {
        return SettingsBean.getInstance().isClusterActivated();
    }

    /** Overridable for tests: the Jahia var directory. */
    String varDiskPath() {
        return SettingsBean.getInstance().getJahiaVarDiskPath();
    }

    /**
     * Generate a fresh key and persist it with owner-only permissions where supported.
     * {@code CREATE_NEW} is the atomicity guarantee: exactly ONE writer can win, so two
     * concurrent activations never write two different keys. Only reached on a standalone
     * server: a cluster node never generates a key (see {@link #loadOrCreateKeyFile}).
     */
    private SecretKey generateAndPersistKey(Path keyFile) throws java.security.NoSuchAlgorithmException, IOException {
        KeyGenerator kg = KeyGenerator.getInstance(ALGORITHM);
        kg.init(KEY_BITS, secureRandom);
        SecretKey generated = kg.generateKey();
        Files.createDirectories(keyFile.getParent());
        try {
            Files.write(keyFile, Base64.getEncoder().encodeToString(generated.getEncoded())
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8), StandardOpenOption.CREATE_NEW);
        } catch (FileAlreadyExistsException race) {
            logger.info("TOTP key file appeared concurrently at {} (cluster boot race) — using the existing key",
                    keyFile);
            return readKeyFile(keyFile);
        }
        restrictPermissions(keyFile);
        logger.info("Generated a new TOTP secret encryption key at {}", keyFile);
        return generated;
    }

    private static SecretKey readKeyFile(Path keyFile) throws IOException {
        byte[] raw = Base64.getDecoder().decode(new String(Files.readAllBytes(keyFile),
                java.nio.charset.StandardCharsets.UTF_8).trim());
        return new SecretKeySpec(raw, ALGORITHM);
    }

    private Path resolveKeyFilePath() {
        return Paths.get(varDiskPath(), KEY_FILE_RELATIVE);
    }

    private static void restrictPermissions(Path keyFile) {
        try {
            Set<PosixFilePermission> ownerOnly = EnumSet.of(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(keyFile, ownerOnly);
        } catch (UnsupportedOperationException | IOException e) {
            // Non-POSIX filesystem (e.g. Windows) — best effort only.
            logger.debug("Could not restrict permissions on {}: {}", keyFile, e.getMessage());
        }
    }
}
