package dev.pvk.pixelvpnkit.data

import android.util.Log
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

object AppLog {
    private const val TAG = "PixelVpnKit"
    private const val MAX_LINES = 200

    private val lock = Any()
    private val ring = ArrayDeque<String>(MAX_LINES)
    private val _lines = MutableStateFlow<List<String>>(emptyList())
    val lines: StateFlow<List<String>> = _lines.asStateFlow()

    private val timeFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue(): SimpleDateFormat =
            SimpleDateFormat("HH:mm:ss", Locale.US)
    }

    @Volatile
    var debugInUiEnabled: Boolean = false

    fun d(component: String, message: String) {
        if (debugInUiEnabled) {
            append("D", component, message)
        }
        runCatching { Log.d(TAG, "[$component] $message") }
    }

    fun i(component: String, message: String) {
        append("I", component, message)
        runCatching { Log.i(TAG, "[$component] $message") }
    }

    fun w(component: String, message: String) {
        append("W", component, message)
        runCatching { Log.w(TAG, "[$component] $message") }
    }

    fun e(component: String, message: String, throwable: Throwable? = null) {
        val full = if (throwable != null) "$message (${throwable.javaClass.simpleName}: ${throwable.message})" else message
        append("E", component, full)
        runCatching { Log.e(TAG, "[$component] $message", throwable) }
    }

    fun clear() {
        synchronized(lock) {
            ring.clear()
            _lines.value = emptyList()
        }
    }

    private fun append(level: String, component: String, message: String) {
        val ts = timeFormat.get()?.format(Date()) ?: ""
        val entry = "$ts [$level/$component] $message"
        synchronized(lock) {
            if (ring.size >= MAX_LINES) {
                ring.removeFirst()
            }
            ring.addLast(entry)
            _lines.value = ring.toList()
        }
    }
}
