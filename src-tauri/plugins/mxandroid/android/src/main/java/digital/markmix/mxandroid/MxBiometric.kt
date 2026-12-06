package digital.markmix.mxandroid

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Fingerprint / face unlock on Android. A vault's master-key parts are encrypted with an AES key
 * that lives in the phone's secure hardware (Android Keystore) and can only be used right after a
 * strong biometric check. Adding a new fingerprint invalidates the key. Nothing leaves the phone.
 */
object MxBiometric {
    private const val PREFS = "mxpass.bio"
    private const val STORE = "AndroidKeyStore"
    private const val AUTH = BiometricManager.Authenticators.BIOMETRIC_STRONG

    class Invalidated : Exception("The fingerprints on this phone changed, so fingerprint unlock was turned off for this vault. Use your master password.")
    class Cancelled(msg: String) : Exception(msg)

    fun available(ctx: Context): Boolean =
        Build.VERSION.SDK_INT >= 24 && BiometricManager.from(ctx).canAuthenticate(AUTH) == BiometricManager.BIOMETRIC_SUCCESS

    private fun alias(key: String): String {
        val d = MessageDigest.getInstance("SHA-256").digest(key.toByteArray())
        return "mxbio_" + d.take(16).joinToString("") { "%02x".format(it) }
    }

    fun has(ctx: Context, key: String): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).contains(alias(key))

    fun remove(ctx: Context, key: String?) {
        val p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ks = KeyStore.getInstance(STORE).apply { load(null) }
        val aliases = if (key == null) p.all.keys.toList() else listOf(alias(key))
        val e = p.edit()
        for (a in aliases) { e.remove(a); runCatching { ks.deleteEntry(a) } }
        e.apply()
    }

    private fun secretKey(alias: String, create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance(STORE).apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { if (!create) return it; ks.deleteEntry(alias) }
        if (!create) return null
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
        gen.init(spec.build())
        return gen.generateKey()
    }

    private fun prompt(activity: FragmentActivity, title: String, cipher: Cipher, done: (Result<Cipher>) -> Unit) {
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle("MXPass")
            .setNegativeButtonText("Use master password")
            .setAllowedAuthenticators(AUTH)
            .build()
        val p = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val c = result.cryptoObject?.cipher
                done(if (c != null) Result.success(c) else Result.failure(Cancelled("The fingerprint check didn't unlock the key.")))
            }
            override fun onAuthenticationError(code: Int, msg: CharSequence) {
                done(Result.failure(Cancelled(msg.toString())))
            }
        })
        p.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    /** Encrypt [secret] behind a new fingerprint-bound key for vault [key]. Call on the UI thread. */
    fun enable(activity: FragmentActivity, key: String, secret: ByteArray, done: (Result<Unit>) -> Unit) {
        try {
            val a = alias(key)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey(a, true))
            prompt(activity, "Turn on fingerprint unlock", cipher) { r ->
                done(r.mapCatching { c ->
                    val sealed = c.doFinal(secret)
                    val value = Base64.encodeToString(c.iv, Base64.NO_WRAP) + ":" + Base64.encodeToString(sealed, Base64.NO_WRAP)
                    activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(a, value).apply()
                })
            }
        } catch (e: Exception) { done(Result.failure(e)) }
    }

    /** Fingerprint check → the secret stored for vault [key]. Call on the UI thread. */
    fun unlock(activity: FragmentActivity, key: String, done: (Result<ByteArray>) -> Unit) {
        try {
            val a = alias(key)
            val stored = activity.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(a, null)
                ?: return done(Result.failure(Exception("Fingerprint unlock isn't set up for this vault on this phone.")))
            val (iv, sealed) = stored.split(":").map { Base64.decode(it, Base64.NO_WRAP) }
            val k = secretKey(a, false) ?: run { remove(activity, key); return done(Result.failure(Invalidated())) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            try {
                cipher.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, iv))
            } catch (_: KeyPermanentlyInvalidatedException) {
                remove(activity, key)
                return done(Result.failure(Invalidated()))
            }
            prompt(activity, "Unlock your vault", cipher) { r -> done(r.mapCatching { c -> c.doFinal(sealed) }) }
        } catch (e: Exception) { done(Result.failure(e)) }
    }
}
