package digital.markmix.mxandroid

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi

/**
 * MXPass autofill. While a vault is unlocked in the app it offers the matching logins right away;
 * otherwise it offers "Unlock MXPass", which opens a picker that waits for the app to unlock.
 * Nothing leaves the phone, and nothing is stored while locked.
 */
@RequiresApi(Build.VERSION_CODES.O)
class MxAutofillService : AutofillService() {

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        val form = FormParser.parse(structure)
        if (form == null || form.ids.isEmpty() || form.packageName == packageName) return callback.onSuccess(null)

        val response = FillResponse.Builder()
        val matches = if (AutofillIndex.unlocked) AutofillIndex.match(this, form.webDomain, form.packageName) else emptyList()
        for (login in matches.take(6)) response.addDataset(dataset(this, form, login))

        val label = when {
            !AutofillIndex.unlocked -> "Unlock MXPass"
            matches.isEmpty() -> "Choose from MXPass…"
            else -> "Search MXPass…"
        }
        val sub = form.webDomain?.let { AutofillIndex.baseDomain(it) } ?: appLabel(form.packageName)
        val pick = Dataset.Builder(presentation(this, label, sub))
        for (id in form.ids) pick.setValue(id, null)
        pick.setAuthentication(pickIntent(this, form).intentSender)
        response.addDataset(pick.build())
        callback.onSuccess(response.build())
    }

    // Saving new logins from other apps isn't offered (yet): add them in MXPass.
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()

    private fun appLabel(pkg: String): String = try {
        packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
    } catch (_: Exception) { pkg }

    companion object {
        fun presentation(ctx: Context, title: String, sub: String?): RemoteViews =
            RemoteViews(ctx.packageName, R.layout.mx_autofill_item).apply {
                setTextViewText(R.id.mx_title, title)
                setTextViewText(R.id.mx_sub, sub ?: "")
            }

        fun dataset(ctx: Context, form: LoginForm, login: Login): Dataset {
            val sub = login.user.ifBlank { "(no username)" }
            val b = Dataset.Builder(presentation(ctx, login.title.ifBlank { "MXPass" }, sub))
            form.username?.let { b.setValue(it, AutofillValue.forText(login.user)) }
            form.password?.let { b.setValue(it, AutofillValue.forText(login.pass)) }
            return b.build()
        }

        private var requestCode = 1

        fun pickIntent(ctx: Context, form: LoginForm): PendingIntent {
            val intent = Intent(ctx, AutofillPickActivity::class.java)
                .putExtra(AutofillPickActivity.EXTRA_DOMAIN, form.webDomain)
                .putExtra(AutofillPickActivity.EXTRA_PACKAGE, form.packageName)
            // Mutable: Android adds the screen structure to it when the user taps the item.
            val flags = PendingIntent.FLAG_CANCEL_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
            return PendingIntent.getActivity(ctx, requestCode++, intent, flags)
        }
    }
}
