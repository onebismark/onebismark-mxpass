package digital.markmix.mxandroid

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi
import java.util.Locale

/** The login fields found on a screen, and where the screen comes from. */
class LoginForm(
    val username: AutofillId?,
    val password: AutofillId?,
    val webDomain: String?,
    val packageName: String,
) {
    val ids: List<AutofillId> get() = listOfNotNull(username, password)
}

/** Finds a username and a password field in an autofill request (apps and browsers). */
@RequiresApi(Build.VERSION_CODES.O)
object FormParser {
    private class Field(val id: AutofillId, val pw: Boolean, val user: Boolean, val focused: Boolean)

    fun parse(structure: AssistStructure): LoginForm? {
        val fields = ArrayList<Field>()
        var domain: String? = null
        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode, fields) { d -> if (domain == null) domain = d }
        }
        val pkg = structure.activityComponent?.packageName ?: ""
        val password = fields.firstOrNull { it.pw && it.focused } ?: fields.firstOrNull { it.pw }
        var user = fields.firstOrNull { it.user && it.focused } ?: fields.firstOrNull { it.user }
        if (user == null && password != null) {
            // No labelled username field: take the text field just before the password.
            val idx = fields.indexOf(password)
            user = fields.subList(0, idx).lastOrNull { !it.pw }
        }
        if (password == null && user == null) return null
        return LoginForm(user?.id, password?.id, domain, pkg)
    }

    private fun walk(node: AssistStructure.ViewNode, out: MutableList<Field>, onDomain: (String) -> Unit) {
        node.webDomain?.takeIf { it.isNotBlank() }?.let(onDomain)
        val id = node.autofillId
        if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE &&
            node.importantForAutofill != View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS) {
            val kind = classify(node)
            if (kind != 0) out.add(Field(id, kind == 2, kind == 1, node.isFocused))
        }
        for (i in 0 until node.childCount) walk(node.getChildAt(i), out, onDomain)
    }

    /** 0 = not a login field, 1 = username / email, 2 = password. */
    private fun classify(node: AssistStructure.ViewNode): Int {
        val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) } ?: emptyList()
        if (hints.any { it.contains("password") }) return 2
        if (hints.any { it == View.AUTOFILL_HINT_USERNAME.lowercase(Locale.ROOT) || it.contains("email") || it.contains("username") }) return 1

        val html = node.htmlInfo
        if (html != null) {
            if (!html.tag.equals("input", ignoreCase = true)) return 0
            val attrs = html.attributes?.associate { (it.first ?: "").lowercase(Locale.ROOT) to (it.second ?: "").lowercase(Locale.ROOT) } ?: emptyMap()
            val type = attrs["type"] ?: "text"
            val ac = attrs["autocomplete"] ?: ""
            if (type == "password" || ac.contains("password")) return 2
            if (type == "hidden" || type == "submit" || type == "checkbox" || type == "radio" || type == "button") return 0
            if (type == "email" || ac.contains("username") || ac.contains("email")) return 1
            if (looksLikeUser("${attrs["name"]} ${attrs["id"]} ${attrs["placeholder"]} ${attrs["aria-label"]}")) return 1
            return 0
        }

        val t = node.inputType
        val cls = t and InputType.TYPE_MASK_CLASS
        val variation = t and InputType.TYPE_MASK_VARIATION
        if (cls == InputType.TYPE_CLASS_TEXT && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) return 2
        if (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return 2
        if (cls == InputType.TYPE_CLASS_TEXT && (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) return 1
        val text = "${node.idEntry} ${node.hint} ${node.contentDescription}"
        if (Regex("pass(word|wd|code)?|pwd|pin\\b", RegexOption.IGNORE_CASE).containsMatchIn(text)) return 2
        if (cls == InputType.TYPE_CLASS_TEXT && looksLikeUser(text)) return 1
        return 0
    }

    private val USER = Regex("user|login|e-?mail|account|identifier|phone|mobile|benutzer|usuario|utilisateur|courriel|identifiant|correo|nome de usu", RegexOption.IGNORE_CASE)
    private fun looksLikeUser(s: String) = USER.containsMatchIn(s)
}
