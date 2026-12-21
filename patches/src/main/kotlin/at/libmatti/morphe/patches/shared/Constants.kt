package at.libmatti.morphe.patches.shared

import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility

object Constants {
    val COMPATIBILITY_NETFLIXED = Compatibility(
        name = "Netflixed",
        packageName = "at.libmatti.netflixed",
        apkFileType = ApkFileType.APK,
        appIconColor = 0xB71C1C,
        targets = listOf(
            AppTarget(
                version = "1.0.0"
            )
        )
    )
}
