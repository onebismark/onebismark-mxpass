package digital.markmix.mxandroid

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import androidx.annotation.RequiresApi
import androidx.appcompat.app.AppCompatActivity
import java.util.Locale

/**
 * Shown when the user taps "Unlock MXPass" / "Search MXPass…" in another app's login form.
 * Locked: offers to open MXPass and fills as soon as the vault is unlocked.
 * Unlocked: a searchable list of logins; the pick is filled and remembered for that app/site.
 */
@RequiresApi(Build.VERSION_CODES.O)
class AutofillPickActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_DOMAIN = "mx.domain"
        const val EXTRA_PACKAGE = "mx.package"
    }

    private var form: LoginForm? = null
    private var domain: String? = null
    private var pkg: String? = null
    private var launchedApp = false
    private var resumed = false
    private val onUnlock: () -> Unit = {
        runOnUiThread {
            if (!isFinishing) {
                showPicker()
                // Came here from "Open MXPass": bring the picker back over the app right after unlocking.
                if (!resumed) runCatching {
                    (getSystemService(ACTIVITY_SERVICE) as android.app.ActivityManager).moveTaskToFront(taskId, 0)
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots or app-switcher previews of the login list.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        @Suppress("DEPRECATION")
        val structure: AssistStructure? = if (Build.VERSION.SDK_INT >= 33)
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        else intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        form = structure?.let { FormParser.parse(it) }
        domain = intent.getStringExtra(EXTRA_DOMAIN) ?: form?.webDomain
        pkg = intent.getStringExtra(EXTRA_PACKAGE) ?: form?.packageName
        if (form == null || form!!.ids.isEmpty()) { setResult(Activity.RESULT_CANCELED); finish(); return }
        AutofillIndex.listen(onUnlock)
        if (AutofillIndex.unlocked) showPicker() else showLocked()
    }

    override fun onPause() {
        resumed = false
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        if (AutofillIndex.unlocked && form != null && !showingPicker) showPicker()
    }

    override fun onDestroy() {
        AutofillIndex.unlisten(onUnlock)
        super.onDestroy()
    }

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun column(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(18), dp(20), dp(12))
    }

    private fun heading(text: String) = TextView(this).apply {
        this.text = text
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
        setPadding(0, 0, 0, dp(6))
    }

    private fun where(): String = domain?.let { AutofillIndex.baseDomain(it) } ?: pkg.orEmpty()

    private fun showLocked() {
        showingPicker = false
        val col = column()
        col.addView(heading("MXPass is locked"))
        col.addView(TextView(this).apply {
            text = "Open MXPass and unlock your vault. Your login for ${where()} will be filled in when you come back."
            setPadding(0, 0, 0, dp(14))
        })
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.END }
        row.addView(Button(this, null, android.R.attr.borderlessButtonStyle).apply {
            text = "Cancel"
            setOnClickListener { setResult(Activity.RESULT_CANCELED); finish() }
        })
        row.addView(Button(this).apply {
            text = "Open MXPass"
            setOnClickListener {
                packageManager.getLaunchIntentForPackage(packageName)?.let { launch ->
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_REORDER_TO_FRONT)
                    launchedApp = true
                    startActivity(launch)
                }
            }
        })
        col.addView(row)
        setContentView(col)
    }

    private var showingPicker = false

    private fun showPicker() {
        val f = form ?: return
        showingPicker = true
        val all = AutofillIndex.all()
        val matches = AutofillIndex.match(this, domain, pkg)
        val ordered = matches + all.filter { a -> matches.none { it.id == a.id } }.sortedBy { it.title.lowercase(Locale.ROOT) }

        val col = column()
        col.addView(heading("Fill ${where()}"))
        val search = EditText(this).apply {
            hint = "Search logins"
            setSingleLine()
        }
        col.addView(search)
        val adapter = LoginAdapter(ordered)
        val list = ListView(this).apply {
            this.adapter = adapter
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(360))
            setOnItemClickListener { _, _, pos, _ -> pick(f, adapter.getItem(pos)) }
        }
        col.addView(list)
        col.addView(Button(this, null, android.R.attr.borderlessButtonStyle).apply {
            text = "Cancel"
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { gravity = Gravity.END }
            setOnClickListener { setResult(Activity.RESULT_CANCELED); finish() }
        })
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val q = s?.toString()?.trim()?.lowercase(Locale.ROOT).orEmpty()
                adapter.show(if (q.isEmpty()) ordered else ordered.filter {
                    it.title.lowercase(Locale.ROOT).contains(q) || it.user.lowercase(Locale.ROOT).contains(q) ||
                        it.hosts.any { h -> h.contains(q) }
                })
            }
        })
        setContentView(col)
        if (ordered.isEmpty()) search.hint = "No logins in the unlocked vaults"
    }

    private fun pick(f: LoginForm, login: Login) {
        val alreadyMatches = (domain != null && login.hosts.any { AutofillIndex.baseDomain(it) == AutofillIndex.baseDomain(domain!!) }) ||
            (domain == null && pkg != null && pkg in login.apps)
        if (!alreadyMatches) Remembered.add(this, AutofillIndex.keyFor(domain, pkg), login.id)
        val reply = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, MxAutofillService.dataset(this, f, login))
        setResult(Activity.RESULT_OK, reply)
        finish()
        // We went through MXPass to unlock: return to the app being filled.
        if (launchedApp) pkg?.let { p -> packageManager.getLaunchIntentForPackage(p) }?.let { back ->
            back.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { startActivity(back) }
        }
    }

    private inner class LoginAdapter(private var items: List<Login>) : BaseAdapter() {
        fun show(list: List<Login>) { items = list; notifyDataSetChanged() }
        override fun getCount() = items.size
        override fun getItem(position: Int) = items[position]
        override fun getItemId(position: Int) = position.toLong()
        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val v = convertView ?: layoutInflater.inflate(R.layout.mx_autofill_item, parent, false)
            val l = items[position]
            v.findViewById<TextView>(R.id.mx_title).text = l.title.ifBlank { "(untitled)" }
            v.findViewById<TextView>(R.id.mx_sub).text = listOf(l.user, l.hosts.firstOrNull().orEmpty()).filter { it.isNotBlank() }.joinToString(" · ")
            return v
        }
    }
}
