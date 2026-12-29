package org.apgo.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts what the app keeps in SharedPreferences: the saved networks with
 * their keys, and the config an always-on restart uses.
 *
 * The key is made inside the Android Keystore and never leaves it. It is not
 * tied to unlocking the phone: Android restarts an always-on VPN by itself.
 */
object SecretBox {
    private const val ALIAS = "apgo.secrets"
    private const val PREFIX = "sealed1:"
    private const val TAG = "APGO"

    /** Values that could not be opened in this run; see [put]. */
    private val unreadable = mutableSetOf<String>()

    @Synchronized
    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build())
        return gen.generateKey()
    }

    /** False after a reset that emptied the Keystore: then old values are gone for good. */
    private fun keyExists(): Boolean = try {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(ALIAS)
    } catch (e: Exception) { true }

    fun isSealed(s: String): Boolean = s.startsWith(PREFIX)

    /** [name] is authenticated with the value, so two values cannot be swapped. */
    fun seal(name: String, plain: String): String {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        c.updateAAD(name.toByteArray())
        val ct = c.doFinal(plain.toByteArray())
        return PREFIX + Base64.encodeToString(c.iv + ct, Base64.NO_WRAP)
    }

    /** Throws if this phone's Keystore cannot open [sealed]. */
    fun open(name: String, sealed: String): String {
        val b = Base64.decode(sealed.removePrefix(PREFIX), Base64.NO_WRAP)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        c.updateAAD(name.toByteArray())
        return String(c.doFinal(b, 12, b.size - 12))
    }

    /**
     * Reads a value from [prefs], or null. One saved before encryption is
     * encrypted on the way. One that cannot be opened reads as missing but is
     * never lost: the Keystore can fail for a moment and work again later.
     */
    @Synchronized
    fun get(ctx: Context, prefs: String, name: String): String? {
        val v = ctx.getSharedPreferences(prefs, Context.MODE_PRIVATE).getString(name, null) ?: return null
        if (!isSealed(v)) {
            put(ctx, prefs, name, v)
            return v
        }
        for (attempt in 1..3) {
            try {
                return open(name, v).also { unreadable.remove("$prefs/$name") }
            } catch (e: Exception) {
                Log.e(TAG, "$name could not be decrypted (attempt $attempt)", e)
                if (attempt < 3) Thread.sleep(50)
            }
        }
        unreadable.add("$prefs/$name")
        return null
    }

    @Synchronized
    fun put(ctx: Context, prefs: String, name: String, value: String) {
        val p = ctx.getSharedPreferences(prefs, Context.MODE_PRIVATE)
        val stored = try {
            seal(name, value)
        } catch (e: Exception) {
            // A few phones ship a broken Keystore. The app's private storage is
            // still encrypted by Android itself; losing the network would be worse.
            Log.e(TAG, "the Android Keystore refused; storing $name without it", e)
            value
        }
        val edit = p.edit()
        if (unreadable.remove("$prefs/$name")) {
            p.getString(name, null)?.let { edit.putString("$name.unreadable", it) }
        }
        edit.putString(name, stored).apply()
    }

    /** The key the core encrypts its own files with (ios/core/statekey.go). */
    @Synchronized
    fun stateKey(ctx: Context): String {
        get(ctx, PREFS, STATE_KEY)?.let { return it }
        if ("$PREFS/$STATE_KEY" in unreadable && keyExists()) {
            // There is a key, it just did not open now. Without it the core
            // refuses to start, which a retry fixes; with a new one it would
            // set this phone's identity aside.
            return ""
        }
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val k = Base64.encodeToString(raw, Base64.NO_WRAP)
        val p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stored = try { seal(STATE_KEY, k) } catch (e: Exception) {
            // Kept in the clear, this key would protect nothing.
            Log.e(TAG, "the Android Keystore refused; the core's files stay as they are", e)
            return ""
        }
        // commit, not apply: the core uses it at once, and a key lost in a crash
        // would take this phone's identity with it.
        return if (p.edit().putString(STATE_KEY, stored).commit()) k else ""
    }

    private const val PREFS = "apgo_secrets"
    private const val STATE_KEY = "state_key"
}
