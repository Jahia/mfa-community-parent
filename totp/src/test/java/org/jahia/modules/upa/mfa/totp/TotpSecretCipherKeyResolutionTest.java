package org.jahia.modules.upa.mfa.totp;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Key resolution of {@link TotpSecretCipher}: every node of a cluster must encrypt with the same
 * key, so the cipher fails closed instead of silently using a node-local key whenever the shared
 * one is not usable.
 */
public class TotpSecretCipherKeyResolutionTest {

    private static final String SECRET = "JBSWY3DPEHPK3PXP";
    private static final String KEY_32_B64 = Base64.getEncoder().encodeToString(filled(32, (byte) 7));
    private static final String OTHER_KEY_32_B64 = Base64.getEncoder().encodeToString(filled(32, (byte) 9));

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private Path varDir;

    @Before
    public void setUp() throws Exception {
        varDir = tmp.newFolder("var").toPath();
    }

    @Test
    public void configuredKey_isUsed() {
        TotpSecretCipher cipher = cipher(false);
        cipher.activate(config(KEY_32_B64));
        assertTrue(cipher.isKeyAvailable());
        assertEquals(SECRET, cipher.decrypt(cipher.encrypt(SECRET)));
        assertFalse("a configured key must not create a key file", Files.exists(keyFile()));
    }

    @Test
    public void configuredKey_sharedByTwoNodes_decryptsAcrossNodes() {
        TotpSecretCipher nodeA = cipher(true);
        TotpSecretCipher nodeB = cipher(true);
        nodeA.activate(config(KEY_32_B64));
        nodeB.activate(config(KEY_32_B64));
        assertEquals(SECRET, nodeB.decrypt(nodeA.encrypt(SECRET)));
    }

    @Test
    public void ocmEnvelope_failsClosed_withoutTouchingTheKeyFile() throws Exception {
        writeKeyFile(OTHER_KEY_32_B64);
        TotpSecretCipher cipher = cipher(false);
        cipher.activate(config("ENC(v3:abcdef0123456789)"));
        assertFalse("an ENC(...) value must not fall back to the key file", cipher.isKeyAvailable());
        assertUnavailable(cipher);
    }

    @Test
    public void ocmEnvelope_thenDecryptedRedelivery_recoversThroughModified() {
        TotpSecretCipher cipher = cipher(true);
        cipher.activate(config("ENC(v3:abcdef0123456789)"));
        assertFalse(cipher.isKeyAvailable());
        // The OSGi Configurations Manager delivers the configuration again, decrypted.
        cipher.activate(config(KEY_32_B64));
        assertTrue(cipher.isKeyAvailable());
        assertEquals(SECRET, cipher.decrypt(cipher.encrypt(SECRET)));
    }

    @Test
    public void invalidBase64_failsClosed_withoutFallingBackToTheKeyFile() throws Exception {
        writeKeyFile(OTHER_KEY_32_B64);
        TotpSecretCipher cipher = cipher(false);
        cipher.activate(config("not base64 !!!"));
        assertFalse(cipher.isKeyAvailable());
        assertUnavailable(cipher);
    }

    @Test
    public void wrongKeyLength_failsClosed() {
        TotpSecretCipher cipher = cipher(false);
        cipher.activate(config(Base64.getEncoder().encodeToString(new byte[10])));
        assertFalse(cipher.isKeyAvailable());
        assertUnavailable(cipher);
    }

    @Test
    public void blankConfiguredKey_standalone_generatesAndReusesTheKeyFile() {
        TotpSecretCipher first = cipher(false);
        first.activate(config("  "));
        assertTrue(first.isKeyAvailable());
        assertTrue(Files.exists(keyFile()));
        String encrypted = first.encrypt(SECRET);

        TotpSecretCipher restarted = cipher(false);
        restarted.activate(Collections.emptyMap());
        assertEquals(SECRET, restarted.decrypt(encrypted));
    }

    @Test
    public void cluster_withoutConfiguredKeyOrKeyFile_doesNotGenerateAKey() {
        TotpSecretCipher cipher = cipher(true);
        cipher.activate(Collections.emptyMap());
        assertFalse(cipher.isKeyAvailable());
        assertFalse("a cluster node must not generate a node-local key", Files.exists(keyFile()));
        assertUnavailable(cipher);
    }

    @Test
    public void cluster_withExistingKeyFile_keepsUsingIt() throws Exception {
        writeKeyFile(KEY_32_B64);
        TotpSecretCipher fromFile = cipher(true);
        fromFile.activate(Collections.emptyMap());
        assertTrue(fromFile.isKeyAvailable());

        TotpSecretCipher fromConfig = cipher(true);
        fromConfig.activate(config(KEY_32_B64));
        assertEquals("the existing key file keeps decrypting what it encrypted",
                SECRET, fromConfig.decrypt(fromFile.encrypt(SECRET)));
    }

    private TotpSecretCipher cipher(boolean cluster) {
        String varPath = varDir.toString();
        return new TotpSecretCipher() {
            @Override
            boolean isClusterActivated() {
                return cluster;
            }

            @Override
            String varDiskPath() {
                return varPath;
            }
        };
    }

    private static Map<String, Object> config(String key) {
        return Collections.singletonMap(TotpSecretCipher.CONFIG_KEY_PROPERTY, key);
    }

    private Path keyFile() {
        return varDir.resolve("mfa-factors").resolve("secret.key");
    }

    private void writeKeyFile(String base64Key) throws Exception {
        Files.createDirectories(keyFile().getParent());
        Files.write(keyFile(), base64Key.getBytes(StandardCharsets.UTF_8));
    }

    private static void assertUnavailable(TotpSecretCipher cipher) {
        try {
            cipher.encrypt(SECRET);
            fail("encrypt must fail while no key is available");
        } catch (IllegalStateException expected) {
            // expected: fail closed
        }
    }

    private static byte[] filled(int length, byte value) {
        byte[] bytes = new byte[length];
        java.util.Arrays.fill(bytes, value);
        return bytes;
    }
}
