package at.libmatti.morphe.patches.timetree

import at.libmatti.morphe.patches.shared.Constants.COMPATABILITY_TIMETREE
import at.libmatti.morphe.patches.shared.GMS_CORE_ARGS
import at.libmatti.morphe.patches.shared.bundleGmsCorePatch
import at.libmatti.morphe.patches.shared.enableGmscorePatch

val gmsCorePatch = enableGmscorePatch(
    bundle = bundleGmsCorePatch(version = "0.3.13.2.250932", download = true),
    args = GMS_CORE_ARGS.copy(
        name = "Add Gms Core Support",
        description = "Bundles GmsCore and hooks it into the app",
        compatibility = COMPATABILITY_TIMETREE,
        startFingerprints = listOf(TimeTreeApplicationOnCreateFingerprint),
    ),
)
