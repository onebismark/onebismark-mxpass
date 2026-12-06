package digital.markmix.mxandroid

import android.content.Context
import java.util.Locale

/** One login the autofill service may offer. Exists only in memory while a vault is unlocked. */
class Login(
    val id: String,
    val title: String,
    val user: String,
    val pass: String,
    val hosts: List<String>,
    val apps: List<String>,
)

/**
 * The unlocked vaults' logins, handed over by the app (in memory only, never written to disk).
 * The app clears it when it locks, and it disappears with the process.
 */
object AutofillIndex {
    @Volatile private var logins: List<Login> = emptyList()
    @Volatile var unlocked = false
        private set
    private val listeners = mutableListOf<() -> Unit>()

    fun set(list: List<Login>) {
        logins = list
        unlocked = true
        val copy = synchronized(listeners) { listeners.toList() }
        copy.forEach { runCatching { it() } }
    }

    fun clear() {
        logins = emptyList()
        unlocked = false
    }

    fun all(): List<Login> = logins

    fun listen(l: () -> Unit) = synchronized(listeners) { listeners.add(l) }
    fun unlisten(l: () -> Unit) = synchronized(listeners) { listeners.remove(l) }

    // ---- matching ----

    /** "accounts.google.com" → "google.com"; "www.bbc.co.uk" → "bbc.co.uk". */
    fun baseDomain(host: String): String {
        val h = host.lowercase(Locale.ROOT).trim().trimEnd('.').removePrefix("www.")
        if (h.isEmpty() || h.all { it.isDigit() || it == '.' } || h.contains(':')) return h // IP address
        val parts = h.split('.')
        if (parts.size <= 2) return h
        val last = parts[parts.size - 1]
        val second = parts[parts.size - 2]
        // Country domains with a second level (co.uk, com.au, com.br, org.ng …)
        val take = if (last.length == 2 && (second.length <= 3 || second in SECOND_LEVEL)) 3 else 2
        return parts.takeLast(take).joinToString(".")
    }

    private val SECOND_LEVEL = setOf("gov", "edu", "org", "net", "com", "co", "ac", "or", "ne", "go")

    /** Entries for a web page (by its domain) or an app (by its package name, or picked before). */
    fun match(ctx: Context, webDomain: String?, pkg: String?): List<Login> {
        val all = logins
        if (all.isEmpty()) return emptyList()
        val out = LinkedHashMap<String, Login>()
        val remembered = Remembered.idsFor(ctx, keyFor(webDomain, pkg))
        all.filter { it.id in remembered }.forEach { out[it.id] = it }
        if (!webDomain.isNullOrBlank()) {
            val base = baseDomain(webDomain)
            all.filter { l -> l.hosts.any { baseDomain(it) == base } }.forEach { out[it.id] = it }
        } else if (!pkg.isNullOrBlank()) {
            all.filter { pkg in it.apps }.forEach { out[it.id] = it }
        }
        return out.values.toList()
    }

    fun keyFor(webDomain: String?, pkg: String?): String =
        if (!webDomain.isNullOrBlank()) "web:" + baseDomain(webDomain) else "app:" + (pkg ?: "")
}

/**
 * Which entry the user picked for an app or site that didn't match on its own, so it's offered
 * directly next time. Stores only entry ids (no names, usernames or passwords), on this phone.
 */
object Remembered {
    private const val PREFS = "mxpass.autofill"

    fun idsFor(ctx: Context, key: String): Set<String> =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet(key, emptySet()) ?: emptySet()

    fun add(ctx: Context, key: String, id: String) {
        val p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val set = HashSet(p.getStringSet(key, emptySet()) ?: emptySet())
        set.add(id)
        p.edit().putStringSet(key, set).apply()
    }

    fun clear(ctx: Context) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
    }
}
