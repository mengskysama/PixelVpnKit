package dev.pvk.pixelvpnkit

import android.os.BatteryManager
import dev.pvk.pixelvpnkit.data.BatteryInfo
import dev.pvk.pixelvpnkit.data.BatteryPowerState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BatteryInfoTest {
    @Test
    fun distinguishesChargingConnectedAndUnplugged() {
        val battery = BatteryInfo(status = BatteryManager.BATTERY_STATUS_CHARGING, isPluggedIn = true)
        assertEquals(BatteryPowerState.CHARGING, battery.powerState)
        assertEquals(
            BatteryPowerState.POWER_CONNECTED,
            battery.copy(status = BatteryManager.BATTERY_STATUS_NOT_CHARGING).powerState
        )
        assertEquals(
            BatteryPowerState.NOT_CHARGING,
            battery.copy(status = BatteryManager.BATTERY_STATUS_DISCHARGING, isPluggedIn = false).powerState
        )
    }

    @Test
    fun fullBatteryShowsConnectedAndKeepsHealthFlag() {
        val full = BatteryInfo(status = BatteryManager.BATTERY_STATUS_FULL, isPluggedIn = true)
        assertEquals(BatteryPowerState.POWER_CONNECTED, full.powerState)
        assertTrue(full.isCharging)
    }
}
