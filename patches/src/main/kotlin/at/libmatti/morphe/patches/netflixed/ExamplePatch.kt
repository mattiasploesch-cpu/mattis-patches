package at.libmatti.morphe.patches.netflixed

import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.patch
import at.libmatti.morphe.patches.shared.Constants.COMPATIBILITY_NETFLIXED

private const val EXTENSION_CLASS = "Lat/libmatti/netflixed/morphe/NetflixedExtension;"

/**
 * Example patch for the Netflixed app (at.libmatti.netflixed).
 *
 * `VersionUtil.getLabel()` normally returns "Netflixed". This patch replaces the
 * method body so it returns the label from the Java extension instead.
 */
@Suppress("unused")
val examplePatch = patch(
    name = "Example Patch",
    description = "Changes the Netflixed label to show that Matti's Patches is applied.",
    default = true
) {
    compatibleWith(COMPATIBILITY_NETFLIXED)

    extendWith("extensions/extension.mpe")

    execute {
        VersionUtilGetLabelFingerprint.method.addInstructions(
            0,
            """
                invoke-static {}, $EXTENSION_CLASS->label()Ljava/lang/String;
                move-result-object v0
                return-object v0
            """
        )
    }
}
