package at.libmatti.morphe.patches.netflixed

import app.morphe.patcher.Fingerprint
import com.android.tools.smali.dexlib2.AccessFlags

/**
 * Matches `VersionUtil.getLabel()` in `at.libmatti.netflixed`.
 *
 * See:
 * https://github.com/MorpheApp/morphe-patcher/blob/main/docs/2_2_1_fingerprinting.md
 */
object VersionUtilGetLabelFingerprint : Fingerprint(
    definingClass = "Lat/libmatti/netflixed/VersionUtil;",
    name = "getLabel",
    accessFlags = listOf(AccessFlags.PUBLIC, AccessFlags.STATIC),
    returnType = "Ljava/lang/String;",
    parameters = listOf()
)
