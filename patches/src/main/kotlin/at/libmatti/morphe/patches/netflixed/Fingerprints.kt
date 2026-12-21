package at.libmatti.morphe.patches.netflixed

import app.morphe.patcher.Fingerprint

/**
 * Matches `VersionUtil.getLabel()` in `at.libmatti.netflixed`.
 *
 * The goal app is written in Kotlin: `VersionUtil.kt` uses `@file:JvmName("VersionUtil")`
 * around a top-level `getLabel()` function, so the bytecode is
 * `Lat/libmatti/netflixed/VersionUtil;->getLabel()Ljava/lang/String;`.
 *
 * See:
 * https://github.com/MorpheApp/morphe-patcher/blob/main/docs/2_2_1_fingerprinting.md
 */
object VersionUtilGetLabelFingerprint : Fingerprint(
    definingClass = "Lat/libmatti/netflixed/VersionUtil;",
    name = "getLabel",
    returnType = "Ljava/lang/String;",
    parameters = listOf()
)
