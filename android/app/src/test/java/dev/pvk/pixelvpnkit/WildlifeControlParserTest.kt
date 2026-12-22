package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.control.WildlifeConstants
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WildlifeControlParserTest {

    @Test
    fun parsesUnavailableAndReadyQsTileStatesFromRealSystemUiDump() {
        val unavailableLine =
            "    CustomTile:    QSTile\$BooleanState[spec=custom(com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService),label=Google VPN,secondaryLabel=正在连接…,stateDescription=null,state=0,sideViewCustomDrawable=null,value=false]"
        val unavailable = WildlifeConstants.parseQsTileStatus(unavailableLine)
        assertNotNull(unavailable)
        assertEquals(0, unavailable!!.state)
        assertFalse(unavailable.isReady)
        assertFalse(unavailable.isActive)
        assertEquals("正在连接…", unavailable.secondaryLabel)

        val activeLine =
            "    CustomTile:    QSTile\$BooleanState[spec=custom(com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService),label=Google VPN,secondaryLabel=已连接,stateDescription=null,state=2,sideViewCustomDrawable=null,value=true]"
        val active = WildlifeConstants.parseQsTileStatus(activeLine)
        assertNotNull(active)
        assertEquals(2, active!!.state)
        assertTrue(active.isReady)
        assertTrue(active.isActive)
        assertEquals("已连接", active.secondaryLabel)

        val inactiveLine =
            "    CustomTile:    QSTile\$BooleanState[spec=custom(com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService),label=Google VPN,secondaryLabel=null,stateDescription=null,state=1,sideViewCustomDrawable=null,value=false]"
        val inactive = WildlifeConstants.parseQsTileStatus(inactiveLine)
        assertNotNull(inactive)
        assertEquals(1, inactive!!.state)
        assertTrue(inactive.isReady)
        assertFalse(inactive.isActive)
        assertEquals("", inactive.secondaryLabel)
    }

    @Test
    fun parsesTileServiceBoundState() {
        assertFalse(WildlifeConstants.parseTileServiceBound(""))
        assertTrue(
            WildlifeConstants.parseTileServiceBound(
                "  * ConnectionRecord{5c3e18b u0 CR WPRI FGSA com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService:@a3d3b5a}"
            )
        )
    }

    @Test
    fun distinguishesConnectingVsDisconnectedSecondaryLabelsAcrossLanguages() {
        assertTrue(WildlifeConstants.isConnectingOrActiveSecondaryLabel("Connecting…"))
        assertTrue(WildlifeConstants.isConnectingOrActiveSecondaryLabel("Connected"))
        assertTrue(WildlifeConstants.isConnectingOrActiveSecondaryLabel("正在连接…"))
        assertTrue(WildlifeConstants.isConnectingOrActiveSecondaryLabel("已连接"))
        assertTrue(WildlifeConstants.isConnectingOrActiveSecondaryLabel("On"))

        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel("Disconnected"))
        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel("Paused"))
        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel("Off"))
        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel("未连接"))
        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel("已断开"))
        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel("已暂停"))
        assertFalse(WildlifeConstants.isConnectingOrActiveSecondaryLabel(""))
    }
}
