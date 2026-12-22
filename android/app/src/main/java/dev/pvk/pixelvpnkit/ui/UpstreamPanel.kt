package dev.pvk.pixelvpnkit.ui

import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.lifecycle.lifecycleScope
import dev.pvk.pixelvpnkit.App
import dev.pvk.pixelvpnkit.R
import dev.pvk.pixelvpnkit.control.ProxyStatus
import dev.pvk.pixelvpnkit.control.NativeWifiAdbClient
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.HandshakeUpstreamType
import dev.pvk.pixelvpnkit.data.RuntimeStateStore
import dev.pvk.pixelvpnkit.databinding.ActivityMainBinding
import dev.pvk.pixelvpnkit.proxy.AndroidUnderlyingSocketBinder
import dev.pvk.pixelvpnkit.proxy.BuiltinRegion
import dev.pvk.pixelvpnkit.proxy.BuiltinRegionsResult
import dev.pvk.pixelvpnkit.proxy.HandshakeSplitProxyServer
import dev.pvk.pixelvpnkit.proxy.HandshakeUpstreamConfig
import dev.pvk.pixelvpnkit.proxy.WssSocks5Client
import dev.pvk.pixelvpnkit.service.KeepAliveService
import dev.pvk.pixelvpnkit.vpn.UnderlyingNetworkTracker
import kotlinx.coroutines.launch

internal class UpstreamPanel(
    private val activity: MainActivity,
    private val binding: ActivityMainBinding,
    private val wifiAdbClient: NativeWifiAdbClient,
    private val isWifiAdbReady: () -> Boolean
) {
    private var suppressHandshakeListener = false
    private var updatingProxySwitch = false
    private var suppressRegionListener = false
    private var builtinRegions: List<BuiltinRegion> = emptyList()
    private var regionsLoadedOnce = false

    fun bind(cfg: AppConfig) {
        binding.tvHandshakeWarning.setText(R.string.hint_handshake_global_proxy_warning)
        suppressHandshakeListener = true
        binding.rgHandshakeUpstreamType.check(
            when (cfg.handshakeUpstreamType) {
                HandshakeUpstreamType.BUILTIN -> R.id.rbHandshakeBuiltin
                HandshakeUpstreamType.SOCKS5 -> R.id.rbHandshakeSocks5
            }
        )
        suppressHandshakeListener = false
        val initialRegions = AppConfig.loadCachedBuiltinRegions(activity)
            .ifEmpty { BuiltinRegionsResult.minimalFallbackRegion(cfg.handshakeBuiltinRegion) }
        bindBuiltinRegionsSpinner(initialRegions, cfg.handshakeBuiltinRegion)
        binding.etHandshakeHost.setText(cfg.handshakeUpstreamHost)
        binding.etHandshakePort.setText(cfg.handshakeUpstreamPort.toString())
        binding.etHandshakeUser.setText(cfg.handshakeUpstreamUser)
        binding.etHandshakePass.setText(cfg.handshakeUpstreamPass)

        refresh()
        if (cfg.handshakeUpstreamType == HandshakeUpstreamType.BUILTIN) {
            refreshBuiltinRegions(silent = true)
        }
        setupListeners()
    }

    private fun currentSelectedHandshakeType(): HandshakeUpstreamType =
        when (binding.rgHandshakeUpstreamType.checkedRadioButtonId) {
            R.id.rbHandshakeBuiltin -> HandshakeUpstreamType.BUILTIN
            else -> HandshakeUpstreamType.SOCKS5
        }

    private fun currentSelectedBuiltinRegionId(): String {
        val pos = binding.spBuiltinRegion.selectedItemPosition
        return builtinRegions.getOrNull(pos)?.id
            ?: AppConfig.load(activity).handshakeBuiltinRegion.ifBlank { WssSocks5Client.DEFAULT_REGION_ID }
    }

    private fun bindBuiltinRegionsSpinner(regions: List<BuiltinRegion>, selectRegionId: String) {
        val choices = regions.ifEmpty { BuiltinRegionsResult.minimalFallbackRegion(selectRegionId) }
        builtinRegions = if (choices.none { it.id.equals(selectRegionId, ignoreCase = true) }) {
            listOf(BuiltinRegion(selectRegionId, selectRegionId, selectRegionId, available = false)) + choices
        } else choices
        val isZh = activity.resources.configuration.locales.get(0)?.language.equals("zh", ignoreCase = true)
        val labels = builtinRegions.map { it.displayLabel(isZh) }
        suppressRegionListener = true
        val adapter = object : ArrayAdapter<String>(activity, android.R.layout.simple_spinner_item, labels) {
            override fun areAllItemsEnabled() = false
            override fun isEnabled(position: Int) = builtinRegions.getOrNull(position)?.available == true
        }.apply {
            setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
        binding.spBuiltinRegion.adapter = adapter
        val idx = builtinRegions.indexOfFirst { it.id.equals(selectRegionId, ignoreCase = true) }
            .takeIf { it >= 0 } ?: 0
        binding.spBuiltinRegion.setSelection(idx, false)
        suppressRegionListener = false
    }

    private fun refreshBuiltinRegions(silent: Boolean) {
        if (!binding.btnRefreshRegions.isEnabled) return
        binding.btnRefreshRegions.isEnabled = false
        activity.lifecycleScope.launch {
            val binder = AndroidUnderlyingSocketBinder {
                UnderlyingNetworkTracker.findCurrentPhysicalNetwork(activity.applicationContext)
            }
            val res = WssSocks5Client.fetchRegions(underlyingBinder = binder)
            binding.btnRefreshRegions.isEnabled = true
            if (res.ok) {
                regionsLoadedOnce = true
                val previous = AppConfig.load(activity)
                AppConfig.saveCachedBuiltinRegions(activity, res)
                val updated = AppConfig.load(activity)
                if (previous.handshakeWsPath != updated.handshakeWsPath ||
                    previous.handshakeBuiltinRegion != updated.handshakeBuiltinRegion
                ) KeepAliveService.reloadHandshakeProxy(activity)
                val desired = updated.handshakeBuiltinRegion
                bindBuiltinRegionsSpinner(res.regions, desired)
                if (!silent) {
                    Toast.makeText(
                        activity,
                        activity.getString(R.string.toast_regions_updated, res.regions.count { it.available }),
                        Toast.LENGTH_SHORT
                    ).show()
                }
            } else if (!silent) {
                Toast.makeText(
                    activity,
                    activity.getString(R.string.toast_regions_failed, res.error),
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }

    private fun validatedUpstream(): HandshakeUpstreamConfig? {
        val type = currentSelectedHandshakeType()
        val port = binding.etHandshakePort.text.toString().trim().toIntOrNull() ?: 0
        if (type == HandshakeUpstreamType.BUILTIN &&
            builtinRegions.getOrNull(binding.spBuiltinRegion.selectedItemPosition)?.available == false
        ) {
            Toast.makeText(activity, R.string.region_unavailable, Toast.LENGTH_SHORT).show()
            return null
        }
        val upstream = HandshakeUpstreamConfig(
            type = type,
            host = if (type == HandshakeUpstreamType.BUILTIN) "" else binding.etHandshakeHost.text.toString().trim(),
            port = if (type == HandshakeUpstreamType.BUILTIN) WssSocks5Client.DEFAULT_BUILTIN_PORT else port,
            username = binding.etHandshakeUser.text.toString().trim(),
            password = binding.etHandshakePass.text.toString(),
            wsPath = AppConfig.load(activity).handshakeWsPath,
            builtinRegion = currentSelectedBuiltinRegionId()
        )
        if (upstream.isValid()) return upstream
        Toast.makeText(activity, R.string.toast_handshake_need_host, Toast.LENGTH_SHORT).show()
        return null
    }

    private fun setupListeners() {
        binding.swSystemGlobalProxy.setOnCheckedChangeListener { _, isChecked ->
            if (updatingProxySwitch) return@setOnCheckedChangeListener
            // Show the actual setting until Android confirms the requested change.
            refresh()
            binding.swSystemGlobalProxy.isEnabled = false
            val change = (activity.application as App).proxyCoordinator.setEnabled(isChecked)
            activity.lifecycleScope.launch {
                if (!change.await()) {
                    Toast.makeText(activity, R.string.toast_system_global_proxy_failed, Toast.LENGTH_SHORT).show()
                }
                refresh()
            }
        }

        binding.rgHandshakeUpstreamType.setOnCheckedChangeListener { _, checkedId ->
            if (suppressHandshakeListener) return@setOnCheckedChangeListener
            refresh()
            if (checkedId == R.id.rbHandshakeBuiltin && !regionsLoadedOnce) {
                refreshBuiltinRegions(silent = true)
            }
        }

        binding.spBuiltinRegion.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressRegionListener) return
                val region = builtinRegions.getOrNull(position) ?: return
                if (!region.available) return
                val cur = AppConfig.load(activity)
                if (cur.handshakeBuiltinRegion != region.id) {
                    val updated = cur.copy(
                        handshakeUpstreamType = currentSelectedHandshakeType(),
                        handshakeBuiltinRegion = region.id
                    )
                    AppConfig.save(activity, updated, saveRegion = true)
                    KeepAliveService.reloadHandshakeProxy(activity)
                }
            }

            override fun onNothingSelected(parent: AdapterView<*>?) = Unit
        }

        binding.btnRefreshRegions.setOnClickListener {
            refreshBuiltinRegions(silent = false)
        }

        binding.btnSaveHandshake.setOnClickListener {
            val current = AppConfig.load(activity)
            val hs = validatedUpstream() ?: return@setOnClickListener
            val updated = when (hs.type) {
                HandshakeUpstreamType.BUILTIN -> current.copy(
                    handshakeUpstreamType = hs.type,
                    handshakeBuiltinRegion = hs.builtinRegion
                )
                HandshakeUpstreamType.SOCKS5 -> current.copy(
                    handshakeUpstreamType = hs.type,
                    handshakeUpstreamHost = hs.host,
                    handshakeUpstreamPort = hs.port,
                    handshakeUpstreamUser = hs.username,
                    handshakeUpstreamPass = hs.password
                )
            }
            AppConfig.save(activity, updated, saveRegion = hs.type == HandshakeUpstreamType.BUILTIN)
            KeepAliveService.reloadHandshakeProxy(activity)
            refresh()
            Toast.makeText(activity, R.string.toast_handshake_saved, Toast.LENGTH_SHORT).show()
        }

        binding.btnTestHandshake.setOnClickListener {
            val hs = validatedUpstream() ?: return@setOnClickListener
            binding.btnTestHandshake.isEnabled = false
            activity.lifecycleScope.launch {
                val binder = AndroidUnderlyingSocketBinder {
                    UnderlyingNetworkTracker.findCurrentPhysicalNetwork(activity.applicationContext)
                }
                val res = HandshakeSplitProxyServer.testUpstream(hs, binder)
                binding.btnTestHandshake.isEnabled = true
                val msg = if (res.ok) {
                    activity.getString(R.string.toast_handshake_test_ok)
                } else {
                    activity.getString(R.string.toast_handshake_test_fail, res.error)
                }
                Toast.makeText(activity, msg, Toast.LENGTH_LONG).show()
            }
        }
    }

    fun refresh() {
        val onWifi = wifiAdbClient.isWifiAvailable()
        val adbReady = isWifiAdbReady()
        val state = RuntimeStateStore.state.value
        val isApplied = state.handshakeGlobalProxyApplied
        updatingProxySwitch = true
        binding.swSystemGlobalProxy.isChecked = isApplied
        updatingProxySwitch = false
        binding.swSystemGlobalProxy.isEnabled = adbReady && !state.proxyChangeInProgress &&
            (isApplied || (state.proxyStatus == ProxyStatus.INACTIVE && state.handshakeProxyActive && !state.proxyCleanupPending))
        val proxyHint = when {
            state.proxyChangeInProgress -> R.string.proxy_updating
            state.proxyCleanupPending -> R.string.proxy_restore_pending
            state.proxyStatus == ProxyStatus.CONFLICT -> R.string.proxy_conflict
            state.proxyStatus == ProxyStatus.UNKNOWN -> R.string.proxy_status_unknown
            !onWifi -> R.string.hint_handshake_not_on_wifi
            !adbReady -> R.string.hint_handshake_requires_adb
            !isApplied && !state.handshakeProxyActive -> R.string.proxy_start_service
            else -> null
        }
        proxyHint?.let { binding.tvHandshakeAdbHint.setText(it) }
        binding.tvHandshakeAdbHint.visibility = if (proxyHint == null) View.GONE else View.VISIBLE
        binding.layoutHandshakeFields.visibility = View.VISIBLE

        val isBuiltin = currentSelectedHandshakeType() == HandshakeUpstreamType.BUILTIN
        binding.layoutBuiltinUpstreamFields.visibility = if (isBuiltin) View.VISIBLE else View.GONE
        binding.layoutCustomUpstreamFields.visibility = if (isBuiltin) View.GONE else View.VISIBLE
    }
}
