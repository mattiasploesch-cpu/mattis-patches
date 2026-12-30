/*
 * PatchUtils: Hilfsfunktionen für Morphe-Patches (ab Patcher 2.3.0), alles in einer Datei.
 *
 * BEGRIFFE
 *   APK          Installationsdatei einer Android-App
 *   Patch        Kotlin-Anweisung, was an der APK geändert wird
 *   Fingerprint  Steckbrief, mit dem Morphe eine Methode wiederfindet
 *   Extension    dein eigener Java-Code, der in die App eingebaut wird
 *
 * VORGEHEN
 *   1. APK in JADX öffnen und die passende Methode suchen.
 *   2. Fingerprint bauen (Abschnitt 1) und mit showMatches prüfen.
 *   3. Methode ändern (Abschnitt 2 oder 3).
 *   4. Patch anwenden und die App testen.
 *
 * KOMPLETTES BEISPIEL (die com.example-Namen sind erfunden)
 *
 *   private const val JAVA = "at.libmatti.extension.ExamplePatches"
 *
 *   val examplePatch = patch(name = "Beispiel", description = "Zeigt PatchUtils.") {
 *       // hier noch compatibleWith(...) für deine App eintragen
 *       extendWith("extensions/extension.mpe")   // nur für eigenen Java-Code nötig
 *
 *       execute {
 *           val tracking = fingerprintByName("com.example.app.Analytics", "sendEvent")
 *           showMatches(tracking)
 *           skipMethod(tracking)
 *
 *           val start = fingerprintByName("com.example.app.MainActivity", "onCreate")
 *           runBefore(start, JAVA, "onAppStart")
 *
 *           setText("app_name", "Meine App")
 *       }
 *   }
 *
 * DAZU DER JAVA-CODE (eigene Datei im Extension-Modul)
 *
 *   package at.libmatti.extension;
 *
 *   public class ExamplePatches {
 *       public static void onAppStart() {
 *           android.util.Log.i("MeinPatch", "App gestartet");
 *       }
 *
 *       // für replaceWithJava: self ist das Objekt, danach die Originalparameter
 *       public static String greeting(Object self, String name) {
 *           return "Servus, " + name + "!";
 *       }
 *
 *       // für changeResult: altes Ergebnis rein, neues raus
 *       public static int limitColumns(int original) {
 *           return Math.min(original, 3);
 *       }
 *   }
 *
 * HÄUFIGE FEHLER
 *   Kein Treffer            Namen prüfen; verschleierte Apps über Texte suchen.
 *   Mehrere Treffer         Fingerprint genauer machen (parameters, returnType).
 *   Java-Methode fehlt      extendWith prüfen; R8-Regel: -keep class at.libmatti.extension.** { *; }
 *   App stürzt ab           mit "adb logcat" nach VerifyError oder NullPointerException suchen.
 */
package at.libmatti.morphe.patches.shared

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.patch.Compatibility
import app.morphe.patcher.patch.patch
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.extensions.InstructionExtensions.replaceInstruction
import app.morphe.patcher.methodCall
import app.morphe.patcher.patch.classDefByOrNull
import app.morphe.patcher.patch.classDefForEach
import app.morphe.patcher.patch.deleteResource
import app.morphe.patcher.patch.listApkEntries
import app.morphe.patcher.patch.mutableClassDefByOrNull
import app.morphe.patcher.patch.resourceFile
import app.morphe.patcher.patch.resourceXml
import app.morphe.patcher.string
import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.iface.reference.StringReference

private fun log(message: String) = println("[PatchUtils] $message")

/* =====================================================================
 * 1) SUCHEN: Diese Funktionen liefern einen normalen Morphe-Fingerprint.
 *    Du kannst ihn an die Funktionen unten geben oder selbst benutzen
 *    (z.B. fingerprint.method).
 * ===================================================================== */

/**
 * Suche über Klasse und Methodenname.
 *
 * Wann? Die Namen sind in JADX lesbar (nicht verschleiert).
 * `parameters` nur angeben, wenn es den Namen mehrmals gibt.
 *
 *     val test = fingerprintByName("com.example.app.Home", "getGreeting", listOf("String"))
 */
fun fingerprintByName(
    className: String,
    methodName: String,
    parameters: List<String>? = null,
    returnType: String? = null,
) = Fingerprint(
    definingClass = toType(className),
    name = methodName,
    parameters = parameters?.map(::toType),
    returnType = returnType?.let(::toType),
)

/**
 * Suche über Texte, die in der Methode stehen.
 *
 * Wann? Die App ist verschleiert (Klassen heißen a, b, c). Log-Meldungen
 * bleiben über Updates oft gleich. Die Texte müssen exakt stimmen und in
 * genau dieser Reihenfolge vorkommen.
 *
 *     val test = fingerprintByText("Checking for update", returnType = "void")
 */
fun fingerprintByText(vararg texts: String, returnType: String? = null): Fingerprint {
    require(texts.isNotEmpty()) { "Mindestens ein Text nötig" }
    return Fingerprint(
        returnType = returnType?.let(::toType),
        filters = texts.map { string(it) },
    )
}

/**
 * Suche nach Methoden, die eine bestimmte andere Methode aufrufen.
 *
 * Wann? Du kennst eine Android- oder Bibliotheksfunktion, deren Name nicht
 * verschleiert wird, und willst wissen, wo die App sie benutzt.
 *
 *     val test = fingerprintByCall("android.webkit.WebView", "loadUrl")
 *     showMatches(test)
 */
fun fingerprintByCall(className: String, methodName: String) = Fingerprint(
    filters = listOf(methodCall(definingClass = toType(className), name = methodName)),
)

/**
 * Schreibt alle Treffer ins Log und ändert nichts. Immer zuerst benutzen!
 *
 * @return Anzahl der Treffer.
 */
fun showMatches(fingerprint: Fingerprint): Int {
    val matches = fingerprint.matchAllOrNull().orEmpty()
    log("${matches.size} Treffer")
    matches.forEach {
        val method = it.originalMethod
        log(
            "  ${javaName(method.returnType)} ${javaName(method.definingClass)}." +
                    "${method.name}(${method.parameterTypes.joinToString { p -> javaName(p.toString()) }})",
        )
    }
    return matches.size
}

/** Zeigt alle Methoden einer Klasse, z.B. showMethods("com.example.app.Home"). */
fun showMethods(className: String) {
    val clazz = classDefByOrNull(toType(className)) ?: error("Klasse nicht gefunden: $className")
    clazz.methods.forEach { method ->
        val params = method.parameterTypes.joinToString { javaName(it.toString()) }
        log("${javaName(method.returnType)} ${method.name}($params)")
    }
}

/* =====================================================================
 * 2) EINFACH: Methode liefert einen festen Wert (ganz ohne eigenen Code)
 *
 * Der Fingerprint muss genau EINE Methode treffen, sonst bricht der Patch ab.
 * ===================================================================== */

/**
 * Die Methode liefert immer `true`. Der Originalcode läuft nicht mehr.
 *
 * Wann? Ein versteckter Schalter, z.B. ein Debug-Menü oder ein Dark-Mode-Flag.
 *
 *     returnTrue(fingerprintByName("com.example.app.DebugConfig", "isDebugMenuEnabled"))
 */
fun returnTrue(fingerprint: Fingerprint) =
    fixedResult(fingerprint, setOf("Z"), "const/4 v0, 0x1\nreturn v0")

/**
 * Die Methode liefert immer `false`.
 *
 * Wann? Eine Abfrage wie "Soll der Bewertungs-Dialog erscheinen?".
 *
 *     returnFalse(fingerprintByName("com.example.app.RatingPrompt", "shouldShow"))
 */
fun returnFalse(fingerprint: Fingerprint) =
    fixedResult(fingerprint, setOf("Z"), "const/4 v0, 0x0\nreturn v0")

/**
 * Die Methode (Rückgabetyp `int`) liefert immer dieselbe Zahl.
 *
 *     returnNumber(fingerprintByName("com.example.app.FeedConfig", "getColumnCount"), 3)
 */
fun returnNumber(fingerprint: Fingerprint, value: Int) =
    fixedResult(fingerprint, setOf("I"), "const v0, $value\nreturn v0")

/**
 * Die Methode (Rückgabetyp `String` oder `CharSequence`) liefert immer denselben Text.
 *
 *     returnText(fingerprintByName("com.example.app.About", "getFooterText"), "Gepatcht von mir")
 */
fun returnText(fingerprint: Fingerprint, text: String) =
    fixedResult(
        fingerprint,
        setOf("Ljava/lang/String;", "Ljava/lang/CharSequence;"),
        "const-string v0, \"${smaliEscape(text)}\"\nreturn-object v0",
    )

/**
 * Die Methode liefert immer `null` (nur bei Objekten, nicht bei int, boolean usw.).
 *
 * Achtung: Wenn die App kein `null` erwartet, stürzt sie ab.
 *
 *     returnNull(fingerprintByName("com.example.app.PromoLoader", "loadBanner"))
 */
fun returnNull(fingerprint: Fingerprint) {
    val method = onlyMethod(fingerprint)
    check(isObject(method.returnType)) { "${method.name} liefert kein Objekt" }
    method.addInstructions(0, "const/4 v0, 0x0\nreturn-object v0")
    fingerprint.clearMatch()
    log("returnNull: ${method.name}")
}

/**
 * Eine `void`-Methode tut nichts mehr.
 *
 * Wann? Tracking, Logging oder ein störendes Popup abschalten.
 *
 *     skipMethod(fingerprintByName("com.example.app.Analytics", "sendEvent"))
 */
fun skipMethod(fingerprint: Fingerprint) =
    fixedResult(fingerprint, setOf("V"), "return-void")

private fun fixedResult(
    fingerprint: Fingerprint,
    allowedTypes: Set<String>,
    smali: String,
) {
    val method = onlyMethod(fingerprint)
    check(method.returnType in allowedTypes) {
        "${method.name} liefert ${javaName(method.returnType)}, erwartet: ${allowedTypes.map(::javaName)}"
    }
    method.addInstructions(0, smali)
    fingerprint.clearMatch()
    log("geändert: ${method.name}")
}

/* =====================================================================
 * 3) EIGENER JAVA-CODE
 *
 * Deine Java-Methode steht im Extension-Modul und muss `public static` sein.
 * Der Patch braucht: extendWith("extensions/extension.mpe")
 *
 * Parameter deiner Java-Methode (bei replaceWithJava und runBefore):
 *   - entweder gar keine,
 *   - oder alle: zuerst das Objekt selbst (entfällt, wenn die Originalmethode
 *     `static` ist), dann alle Originalparameter in gleicher Reihenfolge.
 * App-eigene Klassen kennt dein Java-Code nicht. Nimm dafür `Object`.
 * ===================================================================== */

/**
 * Ersetzt die ganze Methode durch deine Java-Methode.
 *
 * Wann? Ein fester Wert reicht nicht, du brauchst `if`, Schleifen usw.
 * Der Rückgabetyp muss zum Original passen (oder `Object` sein).
 *
 *     // App:  String getGreeting(String name)
 *     // Java: public static String greeting(Object self, String name)
 *     replaceWithJava(fingerprintByName("com.example.app.Home", "getGreeting"), JAVA, "greeting")
 */
fun replaceWithJava(fingerprint: Fingerprint, javaClass: String, javaMethod: String) {
    val method = onlyMethod(fingerprint)
    val java = findJavaMethod(javaClass, javaMethod)
    checkResultType(method.returnType, java.returnType)

    val call = callWithOriginalParameters(
        java, method.definingClass, method.parameterTypes.map { it.toString() },
        AccessFlags.STATIC.isSet(method.accessFlags),
    )
    val end = when (method.returnType) {
        "V" -> "return-void"
        "J", "D" -> "move-result-wide v0\nreturn-wide v0"
        else -> if (isObject(method.returnType)) {
            "move-result-object v0\n${cast(0, method.returnType, java.returnType)}return-object v0"
        } else {
            "move-result v0\nreturn v0"
        }
    }
    method.addInstructions(0, "$call\n$end")
    fingerprint.clearMatch()
    log("ersetzt: ${method.name} -> $javaClass.$javaMethod")
}

/**
 * Führt deinen Java-Code VOR der Originalmethode aus. Das Original läuft danach normal.
 *
 * Wann? Mitloggen, etwas vorbereiten, beim Start eine Meldung zeigen.
 * Deine Java-Methode muss `void` sein.
 *
 *     // Java: public static void onAppStart()
 *     runBefore(fingerprintByName("com.example.app.MainActivity", "onCreate"), JAVA, "onAppStart")
 */
fun runBefore(fingerprint: Fingerprint, javaClass: String, javaMethod: String) {
    val method = onlyMethod(fingerprint)
    val java = findJavaMethod(javaClass, javaMethod)
    check(java.returnType == "V") { "$javaMethod muss void sein" }

    val call = callWithOriginalParameters(
        java, method.definingClass, method.parameterTypes.map { it.toString() },
        AccessFlags.STATIC.isSet(method.accessFlags),
    )
    method.addInstructions(0, call)
    fingerprint.clearMatch()
    log("Hook vor: ${method.name}")
}

/**
 * Das Original läuft, danach darf dein Java-Code das Ergebnis verändern.
 *
 * Wann? Du willst nur etwas anpassen, z.B. Text anhängen oder eine Zahl begrenzen.
 * Deine Java-Methode hat genau EINEN Parameter (das alte Ergebnis) und liefert das neue.
 *
 *     // Java: public static int limit(int original) { return Math.min(original, 5); }
 *     changeResult(fingerprintByName("com.example.app.Feed", "getAdSlotCount"), JAVA, "limit")
 */
fun changeResult(fingerprint: Fingerprint, javaClass: String, javaMethod: String) {
    val method = onlyMethod(fingerprint)
    val java = findJavaMethod(javaClass, javaMethod)
    val type = method.returnType
    check(type != "V") { "${method.name} ist void und hat kein Ergebnis" }
    check(java.parameters.size == 1 && fits(java.parameters[0], type)) {
        "$javaMethod braucht genau einen Parameter vom Typ ${javaName(type)}"
    }
    checkResultType(type, java.returnType)

    val returns = setOf(Opcode.RETURN, Opcode.RETURN_WIDE, Opcode.RETURN_OBJECT)
    val instructions = method.implementation!!.instructions.toList()

    // Von hinten nach vorne, damit sich die noch offenen Positionen nicht verschieben.
    for (index in instructions.indices.reversed()) {
        if (instructions[index].opcode !in returns) continue
        val register = (instructions[index] as OneRegisterInstruction).registerA
        val last = if (type == "J" || type == "D") register + 1 else register
        val (move, ret) = when {
            type == "J" || type == "D" -> "move-result-wide" to "return-wide"
            isObject(type) -> "move-result-object" to "return-object"
            else -> "move-result" to "return"
        }
        val castLine = if (isObject(type)) cast(register, type, java.returnType) else ""

        // replaceInstruction behält Sprungziele, die auf das alte return zeigen.
        method.replaceInstruction(index, "invoke-static/range {v$register .. v$last}, ${java.reference}")
        method.addInstructions(index + 1, "$move v$register\n$castLine$ret v$register")
    }
    fingerprint.clearMatch()
    log("Ergebnis angepasst: ${method.name}")
}

/* ---------------------------------------------------------------------
 * TEXTE IM CODE AUSTAUSCHEN
 *
 * Ohne Fingerprint: in der GANZEN App (auch in Bibliotheken).
 * Mit Fingerprint:  nur in dieser einen Methode.
 * Es zählen nur Texte, die im Code stehen. Für strings.xml gibt es setText.
 * Jede Funktion liefert die Anzahl der Änderungen und bricht bei 0 ab.
 * --------------------------------------------------------------------- */

/**
 * Tauscht Texte aus, die GENAU `oldText` sind. "Hello World" bleibt bei "Hello" unverändert.
 *
 *     replaceString("Hello", "Hi")                       // überall
 *     replaceString("Hello", "Hi", fingerprintByName("com.example.app.Home", "getGreeting"))
 */
fun replaceString(oldText: String, newText: String, fingerprint: Fingerprint? = null): Int =
    transformStrings(fingerprint) { if (it == oldText) newText else it }

/**
 * Tauscht einen Teil innerhalb von Texten aus. Aus "Hello World" wird "Hi World".
 *
 * Vorsicht ohne Fingerprint: Kurze Teile treffen auch interne Schlüssel und Adressen.
 *
 *     replaceStringPart("http://old.example.com", "https://new.example.com")
 */
fun replaceStringPart(part: String, replacement: String, fingerprint: Fingerprint? = null): Int {
    require(part.isNotEmpty()) { "part darf nicht leer sein" }
    return transformStrings(fingerprint) { it.replace(part, replacement) }
}

/**
 * Tauscht per regulärem Ausdruck aus.
 *
 *     replaceStringRegex(Regex("(?i)hello"), "Hi")   // Groß-/Kleinschreibung egal
 */
fun replaceStringRegex(regex: Regex, replacement: String, fingerprint: Fingerprint? = null): Int =
    transformStrings(fingerprint) { regex.replace(it, replacement) }

/**
 * Tauscht mehrere Texte in einem Durchgang (jeweils exakter Treffer).
 *
 *     replaceStrings(mapOf("Hello" to "Hi", "Goodbye" to "Bye"))
 */
fun replaceStrings(replacements: Map<String, String>, fingerprint: Fingerprint? = null): Int =
    transformStrings(fingerprint) { replacements[it] ?: it }

/**
 * Wie [replaceString], aber in allen Methoden einer Klasse.
 *
 *     replaceStringInClass("com.example.app.Home", "Hello", "Hi")
 */
fun replaceStringInClass(className: String, oldText: String, newText: String): Int =
    transformStrings(null, className) { if (it == oldText) newText else it }

/**
 * Zeigt, wo Texte mit `part` im Code stehen. Ändert nichts. Vor dem Austauschen benutzen!
 *
 *     findStrings("Hello")
 */
fun findStrings(part: String): List<String> {
    val hits = mutableListOf<String>()
    classDefForEach { clazz ->
        clazz.methods.forEach { method ->
            method.implementation?.instructions?.forEach {
                val text = stringOf(it)
                if (text != null && part in text) {
                    hits += "${javaName(clazz.type)}.${method.name}: \"$text\""
                }
            }
        }
    }
    hits.forEach(::log)
    log("${hits.size} Fundstellen für '$part'")
    return hits
}

private fun stringOf(instruction: Instruction): String? =
    ((instruction as? ReferenceInstruction)?.reference as? StringReference)?.string

private fun transformStrings(
    fingerprint: Fingerprint?,
    className: String? = null,
    transform: (String) -> String,
): Int {
    val methods = if (fingerprint != null) {
        val matches = fingerprint.matchAllOrNull().orEmpty()
        check(matches.size == 1) { "Fingerprint braucht genau 1 Treffer, hat aber ${matches.size}: $fingerprint" }
        listOf(matches.single().method)
    } else {
        // Erst nur lesen und die betroffenen Klassen merken, dann ändern.
        val wantedType = className?.let(::toType)
        val types = mutableListOf<String>()
        classDefForEach { clazz ->
            if (wantedType != null && clazz.type != wantedType) return@classDefForEach
            val affected = clazz.methods.any { method ->
                method.implementation?.instructions?.any {
                    val text = stringOf(it)
                    text != null && transform(text) != text
                } == true
            }
            if (affected) types += clazz.type
        }
        types.flatMap { mutableClassDefByOrNull(it)!!.methods }
    }

    var changed = 0
    methods.forEach { method ->
        val instructions = method.implementation?.instructions?.toList() ?: return@forEach
        instructions.forEachIndexed { index, instruction ->
            val old = stringOf(instruction) ?: return@forEachIndexed
            val new = transform(old)
            if (new != old) {
                val register = (instruction as OneRegisterInstruction).registerA
                method.replaceInstruction(index, "const-string v$register, \"${smaliEscape(new)}\"")
                changed++
            }
        }
    }
    fingerprint?.clearMatch()
    check(changed > 0) { "Kein passender Text im Code gefunden (Tipp: findStrings)" }
    log("Texte im Code geändert: $changed")
    return changed
}

/* =====================================================================
 * 4) WERBUNG LADEN (AdMob): finden und abschalten
 * ===================================================================== */

private const val ADS = "Lcom/google/android/gms/ads/"
private val adClasses = setOf(
    "${ADS}AdView;", "${ADS}BaseAdView;",
    "${ADS}interstitial/InterstitialAd;", "${ADS}appopen/AppOpenAd;",
)

/** Schreibt nur ins Log, wo die App Banner, Interstitials und App-Open-Anzeigen lädt. */
fun logAdLoadCalls() = classDefForEach { clazz ->
    if (clazz.type.startsWith(ADS)) return@classDefForEach // SDK selbst überspringen
    clazz.methods.forEach { method ->
        method.implementation?.instructions?.forEach {
            val call = (it as? ReferenceInstruction)?.reference as? MethodReference
            if (call != null && call.definingClass in adClasses && call.name in setOf("load", "loadAd")) {
                log("Werbung: ${javaName(clazz.type)}.${method.name} ruft ${call.name} auf")
            }
        }
    }
}

/**
 * Entfernt die Ladeaufrufe für Vollbild-Werbung (Interstitial). Der Rest der Methode läuft weiter.
 *
 *     removeInterstitialLoading()
 *
 * @return Anzahl der entfernten Aufrufe (0, wenn die App keine findet oder die Namen verschleiert sind).
 */
fun removeInterstitialLoading(): Int {
    val target = "${ADS}interstitial/InterstitialAd;"
    val fingerprint = Fingerprint(
        filters = listOf(methodCall(definingClass = target, name = "load")),
        custom = { _, classDef -> !classDef.type.startsWith(ADS) },
    )
    var removed = 0
    fingerprint.matchAllOrNull().orEmpty().forEach { match ->
        val method = match.method
        method.implementation!!.instructions.toList().forEachIndexed { index, instruction ->
            val call = (instruction as? ReferenceInstruction)?.reference as? MethodReference
            if (call?.definingClass == target && call.name == "load") {
                method.replaceInstruction(index, "nop")
                removed++
            }
        }
    }
    fingerprint.clearMatch()
    log("Interstitial-Ladeaufrufe entfernt: $removed")
    return removed
}

/* =====================================================================
 * 5) TEXTE, BILDER UND DATEIEN
 * ===================================================================== */

/**
 * Ändert einen Text aus strings.xml.
 *
 * Ohne Sprachen: alle gefundenen Sprachen. Mit Sprachen: nur diese
 * ("en" ist der Standardordner `values`).
 *
 *     setText("app_name", "Meine App")               // überall
 *     setText("welcome", "Servus!", "de", "de-rAT")  // nur Deutsch
 */
fun setText(key: String, newText: String, vararg languages: String): Int {
    val paths = if (languages.isNotEmpty()) {
        languages.flatMap { languagePaths(it) }
    } else {
        // Sprachdateien stehen nicht unbedingt in der APK-Liste (sie stecken oft in
        // resources.arsc), darum werden übliche Sprachordner zusätzlich ausprobiert.
        val common = java.util.Locale.getISOLanguages().toList() +
                listOf("in", "iw", "de-rAT", "de-rCH", "en-rGB", "es-rUS", "pt-rBR", "zh-rCN", "zh-rTW")
        val listed = listApkEntries("res/").filter { it.matches(Regex("res/values[^/]*/strings\\.xml")) }
        listOf("res/values/strings.xml") + common.map { "res/values-$it/strings.xml" } + listed
    }.distinct()

    val regex = Regex(
        """(<string\b(?=[^>]*\bname="${Regex.escape(key)}")[^>]*(?<!/)>).*?(</string>)""",
        RegexOption.DOT_MATCHES_ALL,
    )
    val escaped = androidEscape(newText)
    var changed = 0
    paths.forEach { path ->
        val file = resourceFile(path)
        if (!file.exists()) return@forEach
        val old = file.readText()
        val matches = regex.findAll(old).count()
        if (matches > 0) {
            file.writeText(regex.replace(old) { "${it.groupValues[1]}$escaped${it.groupValues[2]}" })
            changed += matches
        }
    }
    check(changed > 0) { "Kein Text mit dem Namen '$key' gefunden" }
    log("setText($key): $changed Änderung(en)")
    return changed
}

/**
 * Schreibt eine Textdatei in die APK (neu oder überschrieben).
 *
 *     writeFile("assets/settings.json", """{"darkMode": true}""")
 */
fun writeFile(path: String, content: String) {
    resourceFile(path, false).writeText(content)
    log("geschrieben: $path")
}

/**
 * Löscht eine Datei aus der APK.
 *
 *     deleteFile("assets/promo_video.mp4")
 */
fun deleteFile(path: String) {
    deleteResource(path)
    log("gelöscht: $path")
}

/**
 * Kopiert eine Datei innerhalb der APK (auch Bilder).
 *
 *     copyFile("assets/theme_dark.json", "assets/theme_default.json")
 */
fun copyFile(source: String, target: String) {
    val input = resourceFile(source)
    check(input.exists()) { "Datei nicht gefunden: $source" }
    resourceFile(target, false).writeBytes(input.readBytes())
    log("kopiert: $source -> $target")
}

/**
 * Listet Dateien der originalen APK auf. Gut zum Erkunden.
 *
 *     listFiles("assets/", ".json")
 */
fun listFiles(prefix: String = "", suffix: String = ""): List<String> =
    listApkEntries(prefix).filter { it.endsWith(suffix) }.onEach { log("Datei: $it") }

/**
 * Überschreibt alle Dateien unter `res/`, die so heißen.
 *
 *     replaceAllFilesNamed("splash_logo.xml", "<vector ...>...</vector>")
 */
fun replaceAllFilesNamed(fileName: String, content: String): Int {
    val paths = listApkEntries("res/").filter { it.substringAfterLast('/') == fileName }
    check(paths.isNotEmpty()) { "Keine Datei namens $fileName gefunden" }
    paths.forEach { writeFile(it, content) }
    return paths.size
}

/* ---------------------------------------------------------------------
 * strings.xml IN ALLEN SPRACHEN
 *
 *   setTextAll  setzt EINEN Eintrag (über seinen Namen) in allen Sprachen
 *   setTexts    ersetzt ein Wort oder einen Textteil in EINER Sprache
 *   setTextsAll ersetzt ein Wort oder einen Textteil in ALLEN Sprachen
 * --------------------------------------------------------------------- */

/**
 * Setzt den Eintrag mit diesem Namen in jeder Sprache auf denselben Wert.
 *
 *     setTextAll("app_name", "Meine App")
 */
fun setTextAll(key: String, value: String): Int {
    val escaped = androidEscape(value)
    return editStrings(allStringFiles(), key) { escaped }
}

/**
 * Ersetzt in den angegebenen Sprachen alle Vorkommen in allen Einträgen.
 * Mehrere Sprachen mit Komma trennen. "en" ist der Standardordner `values`.
 * Beim Suchtext zählt die Groß- und Kleinschreibung.
 * Auch Wortteile werden getroffen: "test" steckt auch in "latest".
 *
 *     setTexts("test", "test1", "de")
 *     setTexts("test", "test1", "de,de-rAT,en")
 */
fun setTexts(oldText: String, newText: String, languages: String): Int {
    require(oldText.isNotEmpty()) { "oldText darf nicht leer sein" }
    val paths = languagePaths(languages)
    require(paths.isNotEmpty()) { "Keine Sprache angegeben" }
    paths.filterNot { resourceFile(it).exists() }.forEach { log("Sprachdatei fehlt: $it") }
    return editStrings(paths, null) { replaceInValue(it, oldText, newText) }
}

/**
 * Wie [setTexts], aber in allen Sprachen.
 *
 *     setTextsAll("test", "test1")
 */
fun setTextsAll(oldText: String, newText: String): Int {
    require(oldText.isNotEmpty()) { "oldText darf nicht leer sein" }
    return editStrings(allStringFiles(), null) { replaceInValue(it, oldText, newText) }
}

/** "de, de-rAt, en" -> Pfade zu den strings.xml. Auch "de-AT" wird verstanden. */
private fun languagePaths(languages: String): List<String> =
    languages.split(',').map { it.trim() }.filter { it.isNotEmpty() }.map { code ->
        val match = Regex("([a-zA-Z]{2,3})(?:-r?([a-zA-Z]{2}))?").matchEntire(code)
        val folder = if (match == null) {
            "values-$code" // Sonderfälle wie b+sr+Latn unverändert
        } else {
            val language = match.groupValues[1].lowercase()
            val region = match.groupValues[2].uppercase()
            when {
                region.isNotEmpty() -> "values-$language-r$region"
                language == "en" -> "values"
                else -> "values-$language"
            }
        }
        "res/$folder/strings.xml"
    }.distinct()

/** Alle Sprachordner, die der Patcher entpackt hat und die eine strings.xml enthalten. */
private fun allStringFiles(): List<String> {
    // Der erste Zugriff entpackt die Ressourcen, danach liegen die Sprachordner nebeneinander.
    val resFolder = resourceFile("res/values/strings.xml").parentFile?.parentFile
    return resFolder?.listFiles().orEmpty()
        .filter { it.name == "values" || it.name.startsWith("values-") }
        .filter { it.resolve("strings.xml").exists() }
        .map { "res/${it.name}/strings.xml" }
}

/** Ändert den Inhalt der Einträge. Ohne `key` werden alle Einträge bearbeitet. */
private fun editStrings(paths: List<String>, key: String?, transform: (String) -> String): Int {
    val entry = Regex("""(<string(?=\s)[^>]*(?<!/)>)(.*?)(</string>)""", RegexOption.DOT_MATCHES_ALL)
    var changed = 0
    paths.forEach { path ->
        val file = resourceFile(path)
        if (!file.exists()) return@forEach
        var changedHere = 0
        val result = entry.replace(file.readText()) { match ->
            val (open, content, close) = match.destructured
            if (key != null && !open.contains("name=\"$key\"")) return@replace match.value
            val newContent = transform(content)
            if (newContent != content) changedHere++
            open + newContent + close
        }
        if (changedHere > 0) {
            file.writeText(result)
            changed += changedHere
        }
    }
    check(changed > 0) { "Nichts geändert: kein passender Eintrag in ${paths.size} Datei(en)" }
    log("strings.xml: $changed Eintrag/Einträge geändert")
    return changed
}

/** Ersetzt nur im sichtbaren Text, nicht in Tags wie <b> und nicht in Verweisen (@string/...). */
private fun replaceInValue(content: String, oldText: String, newText: String): String {
    if (content.startsWith("@") || "<![CDATA[" in content) return content
    val tag = Regex("<[^>]*>")
    fun edit(part: String): String {
        val quoted = part.length >= 2 && part.startsWith("\"") && part.endsWith("\"") && !part.endsWith("\\\"")
        val plain = androidUnescape(if (quoted) part.substring(1, part.length - 1) else part)
        if (oldText !in plain) return part
        val result = androidEscape(plain.replace(oldText, newText))
        return if (quoted) "\"$result\"" else result
    }
    val result = StringBuilder()
    var position = 0
    tag.findAll(content).forEach {
        result.append(edit(content.substring(position, it.range.first))).append(it.value)
        position = it.range.last + 1
    }
    return result.append(edit(content.substring(position))).toString()
}

private fun androidUnescape(value: String): String {
    val xml = value.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
        .replace("&apos;", "'").replace("&amp;", "&")
    return Regex("""\\(u[0-9a-fA-F]{4}|.)""").replace(xml) {
        val code = it.groupValues[1]
        when {
            code == "n" -> "\n"
            code == "t" -> "\t"
            code.length == 5 -> code.drop(1).toInt(16).toChar().toString()
            else -> code
        }
    }
}

/* =====================================================================
 * Intern – das musst du zum Benutzen nicht verstehen
 * ===================================================================== */

private val primitives = mapOf(
    "void" to "V", "boolean" to "Z", "byte" to "B", "short" to "S", "char" to "C",
    "int" to "I", "long" to "J", "float" to "F", "double" to "D",
)

/** "com.example.App" -> "Lcom/example/App;" */
private fun toType(name: String): String = when {
    name in primitives -> primitives.getValue(name)
    name in primitives.values -> name
    name.startsWith("[") || (name.startsWith("L") && name.endsWith(";")) -> name
    name.endsWith("[]") -> "[" + toType(name.dropLast(2))
    name == "String" -> "Ljava/lang/String;"
    else -> "L" + name.replace('.', '/') + ";"
}

/** "Lcom/example/App;" -> "com.example.App" */
private fun javaName(type: String): String = when {
    type.startsWith("[") -> javaName(type.drop(1)) + "[]"
    type.startsWith("L") -> type.drop(1).dropLast(1).replace('/', '.')
    else -> primitives.entries.firstOrNull { it.value == type }?.key ?: type
}

private fun isObject(type: String) = type.startsWith("L") || type.startsWith("[")

private fun onlyMethod(fingerprint: Fingerprint) = run {
    val matches = fingerprint.matchAllOrNull().orEmpty()
    if (matches.size != 1) showMatches(fingerprint)
    check(matches.size == 1) { "Fingerprint braucht genau 1 Treffer, hat aber ${matches.size}: $fingerprint" }
    matches.single().method.also {
        check(!it.name.startsWith("<")) { "Konstruktoren werden nicht unterstützt" }
        check(it.implementation != null) { "${it.name} hat keinen Code (abstract/native)" }
    }
}

private class JavaMethod(val reference: String, val parameters: List<String>, val returnType: String)

private fun findJavaMethod(javaClass: String, javaMethod: String): JavaMethod {
    val type = toType(javaClass)
    val clazz = classDefByOrNull(type)
        ?: error("Java-Klasse $javaClass fehlt. extendWith(...) vergessen?")
    val method = clazz.methods.singleOrNull {
        it.name == javaMethod &&
                AccessFlags.STATIC.isSet(it.accessFlags) &&
                AccessFlags.PUBLIC.isSet(it.accessFlags)
    } ?: error("$javaClass braucht genau eine 'public static' Methode namens $javaMethod")
    val params = method.parameterTypes.map { it.toString() }
    return JavaMethod(
        "$type->$javaMethod(${params.joinToString("")})${method.returnType}",
        params,
        method.returnType,
    )
}

private fun fits(javaType: String, appType: String) =
    javaType == appType || (javaType == "Ljava/lang/Object;" && isObject(appType))

private fun checkResultType(appType: String, javaType: String) {
    check(fits(javaType, appType)) {
        "Rückgabetyp passt nicht: App braucht ${javaName(appType)}, Java liefert ${javaName(javaType)}"
    }
}

private fun cast(register: Int, appType: String, javaType: String) =
    if (appType == javaType) "" else "check-cast v$register, $appType\n"

private fun callWithOriginalParameters(
    java: JavaMethod,
    classType: String,
    parameterTypes: List<String>,
    isStatic: Boolean,
): String {
    if (java.parameters.isEmpty()) return "invoke-static {}, ${java.reference}"

    val expected = (if (isStatic) emptyList() else listOf(classType)) + parameterTypes
    check(
        java.parameters.size == expected.size &&
                java.parameters.zip(expected).all { (j, a) -> fits(j, a) },
    ) { "Java-Parameter passen nicht. Erwartet: (${expected.joinToString { javaName(it) }})" }

    // long und double belegen zwei Register.
    val registers = expected.size + expected.count { it == "J" || it == "D" }
    return "invoke-static/range {p0 .. p${registers - 1}}, ${java.reference}"
}

private fun smaliEscape(value: String) =
    value.replace("\\", "\\\\").replace("\"", "\\\"")
        .replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")

private fun androidEscape(value: String): String {
    val escaped = value.replace("\\", "\\\\").replace("'", "\\'").replace("\"", "\\\"")
        .replace("\n", "\\n").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return if (escaped.startsWith("@") || escaped.startsWith("?")) "\\$escaped" else escaped
}


/* =====================================================================
 * 6) GMSCORE / MICROG, GEBUNDELTE APPS, DOWNLOAD UND ASSETS
 * ===================================================================== */

const val GMS_CORE_JAVA = "at.libmatti.netflixed.morphe.GmsCoreSupport"
const val GMSCORE_PACKAGE = "app.revanced.android.gms"
const val GMSCORE_DEFAULT_ASSET = "assets/gmscore.apk"
const val GMSCORE_PROPERTIES_ASSET = "assets/libmatti_bundled.properties"
const val GMSCORE_DOWNLOAD_URL_TEMPLATE =
    "https://github.com/ReVanced/GmsCore/releases/download/v{version}/{package}-{pversion}{user}{signed}.apk"

/**
 * Beschreibt eine App-APK, die in die gepatchte App eingebettet wird.
 * [bundleGmsCorePatch] liefert eine fertige Konfiguration für GmsCore/MicroG;
 * [BundledApk] kann aber auch für jede andere App genutzt werden.
 */
open class BundledApk(
    val name: String = "gmscore",
    val packageName: String = GMSCORE_PACKAGE,
    val version: String = "",
    val signed: Boolean = true,
    val releaseIteration: String = "004",
    val isUserAPK: Boolean = false,
    val assetPath: String = GMSCORE_DEFAULT_ASSET,
    val resourcePath: String = "",
    val download: Boolean = false,
    val url: String = "",
    val urlTemplate: String = GMSCORE_DOWNLOAD_URL_TEMPLATE,
    val fileName: String = "gmscore.apk",
    val sha256: String = "",
    val installOnStart: Boolean = true,
    val optional: Boolean = false,
    val overwrite: Boolean = true,
    val timeoutMs: Int = 60000,
) {
    fun resolvedUrl(): String {
        if (url.isNotBlank()) return url
        return urlTemplate
            .replace("{version}", version)
            .replace("{package}", packageName)
            .replace("{pversion}", version.split(".").asReversed()[0].plus(releaseIteration))
            .replace("{name}", name)
            .replace("{user}", if (isUserAPK) "-user" else "")
            .replace("{signed]", if (signed) "-signed" else "")
    }

    fun copy(
        name: String = this.name,
        packageName: String = this.packageName,
        version: String = this.version,
        signed: Boolean = this.signed,
        releaseIteration: String = this.releaseIteration,
        isUserAPK: Boolean = this.isUserAPK,
        assetPath: String = this.assetPath,
        resourcePath: String = this.resourcePath,
        download: Boolean = this.download,
        url: String = this.url,
        urlTemplate: String = this.urlTemplate,
        fileName: String = this.fileName,
        sha256: String = this.sha256,
        installOnStart: Boolean = this.installOnStart,
        optional: Boolean = this.optional,
        overwrite: Boolean = this.overwrite,
        timeoutMs: Int = this.timeoutMs,
    ): BundledApk = BundledApk(
        name, packageName, version, signed, releaseIteration, isUserAPK, assetPath, resourcePath, download, url, urlTemplate,
        fileName, sha256, installOnStart, optional, overwrite, timeoutMs
    )
}

typealias GmsCoreBundle = BundledApk

/** Fabrik für GmsCore-Konfigurationen. Als Wert und als Funktion nutzbar. */
class GmsCoreBundleFactory : BundledApk() {
    operator fun invoke(
        version: String = "",
        signed: Boolean = true,
        releaseIteration: String = "004",
        isUserAPK: Boolean = false,
        download: Boolean = false,
        assetPath: String = GMSCORE_DEFAULT_ASSET,
        resourcePath: String = "",
        url: String = "",
        urlTemplate: String = GMSCORE_DOWNLOAD_URL_TEMPLATE,
        packageName: String = GMSCORE_PACKAGE,
        fileName: String = "gmscore.apk",
        sha256: String = "",
        installOnStart: Boolean = true,
        optional: Boolean = false,
        overwrite: Boolean = true,
        timeoutMs: Int = 60000,
        name: String = "gmscore",
    ): GmsCoreBundle = BundledApk(
        name = name,
        signed = signed,
        releaseIteration = releaseIteration,
        isUserAPK = isUserAPK,
        packageName = packageName,
        version = version,
        assetPath = assetPath,
        resourcePath = resourcePath,
        download = download,
        url = url,
        urlTemplate = urlTemplate,
        fileName = fileName,
        sha256 = sha256,
        installOnStart = installOnStart,
        optional = optional,
        overwrite = overwrite,
        timeoutMs = timeoutMs,
    )
}

/**
 * GmsCore/MicroG-Konfiguration. Beispiele:
 *
 *     val test = bundleGmsCorePatch
 *     val gms142 = bundleGmsCorePatch(version = "5.1.0", download = true)
 *     val local = bundleGmsCorePatch(resourcePath = "/libmatti/gmscore/gmscore.apk")
 *     val own = bundleGmsCorePatch(assetPath = "assets/microg.apk", packageName = "com.google.android.gms")
 */
val bundleGmsCorePatch: GmsCoreBundleFactory = GmsCoreBundleFactory()

/* -------------------- Fingerprints für GMS-Prüfungen -------------------- */

val gmsCorePlayServicesUtilFingerprint = fingerprintByName(
    "com.google.android.gms.common.GooglePlayServicesUtil",
    "isGooglePlayServicesAvailable",
    listOf("android.content.Context"),
)
val gmsCoreApiAvailabilityFingerprint = fingerprintByName(
    "com.google.android.gms.common.GoogleApiAvailability",
    "isGooglePlayServicesAvailable",
    listOf("android.content.Context"),
)
val gmsCoreUtilLightFingerprint = fingerprintByName(
    "com.google.android.gms.common.GooglePlayServicesUtilLight",
    "isGooglePlayServicesAvailable",
    listOf("android.content.Context"),
)
val gmsCoreConnectionResultSuccessFingerprint = fingerprintByName(
    "com.google.android.gms.common.ConnectionResult",
    "isSuccess",
    listOf("int"),
)
val gmsCoreAvailabilityFingerprints: List<Fingerprint> = listOf(
    gmsCorePlayServicesUtilFingerprint,
    gmsCoreApiAvailabilityFingerprint,
    gmsCoreUtilLightFingerprint,
    gmsCoreConnectionResultSuccessFingerprint,
)

/** Prüft eine Signatur-/Paket-Methode (boolean) auf true/false. */
fun patchBooleanFingerprints(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int {
    var patched = 0
    val smali = if (value) "const/4 v0, 0x1\nreturn v0" else "const/4 v0, 0x0\nreturn v0"
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) {
            error("Fingerprint nicht gefunden: $fingerprint")
        }
        matches.forEach { match ->
            val method = match.method
            if (method.returnType == "Z") {
                method.addInstructions(0, smali)
                patched++
                log("boolean gepatcht ($value): ${method.name}")
            } else {
                log("übersprungen (kein boolean): ${method.name}")
            }
        }
        fingerprint.clearMatch()
    }
    log("boolean-Fingerprints gepatcht: $patched")
    return patched
}

/**
 * Lässt alle GMS-Verfügbarkeitsprüfungen Erfolg liefern (0 = SUCCESS bzw. true).
 * Nützlich für Apps, die Google Play Services verlangen, aber mit MicroG laufen sollen.
 */
fun patchGmsCoreAvailability(
    fingerprints: List<Fingerprint> = gmsCoreAvailabilityFingerprints,
    successCode: Int = 0,
    required: Boolean = false,
): Int {
    var patched = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) {
            error("GMS-Fingerprint nicht gefunden: $fingerprint")
        }
        matches.forEach { match ->
            val method = match.method
            when (method.returnType) {
                "I" -> method.addInstructions(0, "const v0, $successCode\nreturn v0")
                "Z" -> method.addInstructions(0, "const/4 v0, 0x1\nreturn v0")
                "J" -> method.addInstructions(0, "const-wide/16 v0, $successCode\nreturn-wide v0")
                else -> {
                    log("übersprungen (Rückgabetyp ${method.returnType}): ${method.name}")
                    return@forEach
                }
            }
            patched++
            log("GMS-Verfügbarkeit gepatcht: ${method.name} (${method.returnType})")
        }
        fingerprint.clearMatch()
    }
    log("GMS-Verfügbarkeit: $patched Methode(n) gepatcht")
    return patched
}

/** Hängt einen Aufruf von GmsCoreSupport.installBundledApk() vor eine Methode. */
fun patchInstallHook(
    fingerprint: Fingerprint,
    javaClass: String = GMS_CORE_JAVA,
    javaMethod: String = "installBundledApk",
) {
    runBefore(fingerprint, javaClass, javaMethod)
}

/* -------------------- Download, Hashing, Assets -------------------- */

private fun downloadBytes(url: String, timeoutMs: Int = 60000, maxRedirects: Int = 5): ByteArray {
    var current = URL(url)
    var redirects = 0
    while (true) {
        val connection = current.openConnection() as HttpURLConnection
        connection.connectTimeout = timeoutMs
        connection.readTimeout = timeoutMs
        connection.instanceFollowRedirects = false
        connection.setRequestProperty("User-Agent", "Matti-Patches/1.0")
        try {
            val code = connection.responseCode
            if (code in 300..399 && redirects < maxRedirects) {
                val location = connection.getHeaderField("Location")
                    ?: error("HTTP $code ohne Location für $url")
                current = URL(current, location)
                redirects++
                continue
            }
            if (code !in 200..299) error("HTTP $code beim Laden von $url")
            return connection.inputStream.use { it.readBytes() }
        } finally {
            connection.disconnect()
        }
    }
}

/** Lädt eine Datei herunter und speichert sie unter [target]. */
fun downloadToFile(url: String, target: File, timeoutMs: Int = 60000): File {
    val bytes = downloadBytes(url, timeoutMs)
    target.parentFile?.mkdirs()
    target.writeBytes(bytes)
    log("heruntergeladen: $url -> ${target.path} (${bytes.size} Bytes)")
    return target
}

/** Lädt eine URL direkt in eine Datei der zu patchenden APK (z.B. assets/app.apk). */
fun downloadToAsset(url: String, assetPath: String, timeoutMs: Int = 60000): ByteArray {
    val bytes = downloadBytes(url, timeoutMs)
    writeAsset(assetPath, bytes)
    log("heruntergeladen in APK: $url -> $assetPath (${bytes.size} Bytes)")
    return bytes
}

/** Wie [downloadToAsset], schreibt aber in den Ressourcenbaum (res/... oder assets/...). */
fun downloadToResource(url: String, resourcePath: String, timeoutMs: Int = 60000): ByteArray {
    val bytes = downloadBytes(url, timeoutMs)
    resourceFile(resourcePath, false).writeBytes(bytes)
    log("heruntergeladen in Ressource: $url -> $resourcePath (${bytes.size} Bytes)")
    return bytes
}

/** Schreibt Binärdaten in die Assets der APK. */
fun writeAsset(assetPath: String, bytes: ByteArray) {
    resourceFile(assetPath, false).writeBytes(bytes)
    log("Asset geschrieben: $assetPath (${bytes.size} Bytes)")
}

/** Liest Binärdaten aus den Assets der APK, oder null wenn nicht vorhanden. */
fun readAsset(assetPath: String): ByteArray? {
    val file = resourceFile(assetPath)
    return if (file.exists() && file.isFile) file.readBytes() else null
}

fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

fun sha256Hex(file: File): String = sha256Hex(file.readBytes())

/** Lädt die APK aus [bundle] (Download oder Patch-Ressource/Bundle-Resource) und prüft optional sha256. */
fun loadBundledApkBytes(bundle: BundledApk): ByteArray? {
    val bytes: ByteArray? = when {
        bundle.download -> {
            val url = bundle.resolvedUrl()
            require(url.isNotBlank()) { "${bundle.name}: download=true braucht url oder urlTemplate" }
            log("lade ${bundle.name} ${bundle.version} von $url")
            downloadBytes(url, bundle.timeoutMs)
        }
        bundle.resourcePath.isNotBlank() -> {
            val loader = object {}.javaClass.classLoader
            val path = if (bundle.resourcePath.startsWith("/")) bundle.resourcePath else "/${bundle.resourcePath}"
            val stream = loader.getResourceAsStream(path)
            if (stream == null && bundle.optional) {
                log("optionale Ressource fehlt: $path")
                null
            } else {
                requireNotNull(stream) { "Bundled resource fehlt: $path" }
                stream.use { it.readBytes() }
            }
        }
        else -> readAsset(bundle.assetPath)
    }
    if (bytes == null) return null
    if (bundle.sha256.isNotBlank()) {
        val actual = sha256Hex(bytes)
        require(actual.equals(bundle.sha256, ignoreCase = true)) {
            "${bundle.name}: sha256 passt nicht (erwartet ${bundle.sha256}, erhalten $actual)"
        }
    }
    return bytes
}

/**
 * Bettet die App-APK aus [bundle] in die zu patchende APK ein und schreibt die
 * Konfiguration nach [propertiesAsset]. Gibt true zurück, wenn etwas eingebettet wurde.
 */
fun embedBundledApk(
    bundle: BundledApk,
    propertiesAsset: String = GMSCORE_PROPERTIES_ASSET,
): Boolean {
    val bytes = loadBundledApkBytes(bundle) ?: return false
    if (bundle.overwrite || readAsset(bundle.assetPath) == null) {
        writeAsset(bundle.assetPath, bytes)
    }
    val properties = LinkedHashMap<String, String>()
    val existing = resourceFile(propertiesAsset)
    if (existing.exists()) {
        existing.readText().lineSequence().forEach { line ->
            val index = line.indexOf('=')
            if (index > 0) properties[line.substring(0, index).trim()] = line.substring(index + 1).trim()
        }
    }
    val prefix = bundle.name.let { if (it == "gmscore") "gmscore" else "app.${it}" }
    properties["$prefix.package"] = bundle.packageName
    properties["$prefix.asset"] = bundle.assetPath
    properties["$prefix.fileName"] = bundle.fileName
    properties["$prefix.version"] = bundle.version
    properties["$prefix.sha256"] = sha256Hex(bytes)
    if (bundle.name == "gmscore") {
        properties["package"] = bundle.packageName
        properties["asset"] = bundle.assetPath
        properties["fileName"] = bundle.fileName
        properties["version"] = bundle.version
    }
    resourceFile(propertiesAsset, false).writeText(
        properties.entries.joinToString("\n") { "${it.key}=${it.value}" } + "\n",
    )
    log("gebündelt: ${bundle.name} ${bundle.version} -> ${bundle.assetPath} (${bytes.size} Bytes)")
    return true
}

/**
 * Patch, der eine beliebige App-APK aus einer Bundle-Konfiguration einbettet.
 * Für GmsCore im Normalfall [addGmsCorePatch] verwenden.
 */
fun bundleAppPatch(
    bundle: BundledApk,
    name: String = "Bundle ${bundle.name}",
    description: String = "Embed ${bundle.name} ${bundle.version} as app asset",
    default: Boolean = true,
    compatibility: Compatibility? = null,
    extendExtension: Boolean = false,
    propertiesAsset: String = GMSCORE_PROPERTIES_ASSET,
) = patch(name = name, description = description, default = default) {
    if (compatibility != null) compatibleWith(compatibility)
    if (extendExtension) extendWith("extensions/extension.mpe")
    execute {
        val embedded = embedBundledApk(bundle, propertiesAsset)
        if (!embedded && !bundle.optional) error("${bundle.name} konnte nicht eingebettet werden")
    }
}

/**
 * Fügt GmsCore/MicroG-Unterstützung zu einer App hinzu: bettet die (optionale)
 * GmsCore-APK ein, patcht GMS-Verfügbarkeitsprüfungen auf Erfolg und kann
 * weitere Signatur-/Paketprüfungen sowie einen Installations-Hook patchen.
 *
 *     val test = bundleGmsCorePatch(version = "5.1.0", download = true)
 *     val gmsPatch = addGmsCorePatch(bundle = test)
 *
 *     val own = addGmsCorePatch(
 *         bundle = bundleGmsCorePatch(resourcePath = "/libmatti/gmscore/gmscore.apk"),
 *         name = "MicroG support",
 *         packageName = "com.google.android.gms",
 *         successCode = 0,
 *         installFingerprint = fingerprintByName("com.example.app.MainActivity", "onCreate"),
 *     )
 */
fun addGmsCorePatch(
    bundle: BundledApk = bundleGmsCorePatch,
    name: String = "GmsCore support",
    description: String = "Use bundled MicroG/GmsCore as Google Play services replacement",
    default: Boolean = true,
    compatibility: Compatibility? = null,
    packageName: String = bundle.packageName,
    gmsPackageNames: List<String> = listOf("com.google.android.gms", "com.android.vending"),
    availabilityFingerprints: List<Fingerprint> = gmsCoreAvailabilityFingerprints,
    successCode: Int = 0,
    patchAvailability: Boolean = true,
    availabilityRequired: Boolean = false,
    signatureFingerprints: List<Fingerprint> = gmsSignatureFingerprints,
    patchSignatureChecks: Boolean = true,
    signatureRequired: Boolean = false,
    signatureValue: Boolean = true,
    installOnStart: Boolean = bundle.installOnStart,
    installFingerprint: Fingerprint? = null,
    extendExtension: Boolean = true,
    propertiesAsset: String = GMSCORE_PROPERTIES_ASSET,
    extraAssets: Map<String, ByteArray> = emptyMap(),
    onPatched: (() -> Unit)? = null,
) = patch(name = name, description = description, default = default) {
    if (compatibility != null) compatibleWith(compatibility)
    if (extendExtension) extendWith("extensions/extension.mpe")
    execute {
        val effective = bundle.copy(
            packageName = packageName,
            installOnStart = installOnStart,
        )
        val embedded = embedBundledApk(effective, propertiesAsset)
        if (!embedded && !bundle.optional) error("${bundle.name} konnte nicht eingebettet werden")
        log("GmsCore-Pakete: ${gmsPackageNames.joinToString()}")
        extraAssets.forEach { (path, bytes) -> writeAsset(path, bytes) }
        if (patchAvailability) {
            patchGmsCoreAvailability(availabilityFingerprints, successCode, availabilityRequired)
        }
        if (patchSignatureChecks && signatureFingerprints.isNotEmpty()) {
            patchBooleanFingerprints(signatureFingerprints, signatureValue, signatureRequired)
        }
        if (installOnStart && installFingerprint != null) {
            patchInstallHook(installFingerprint)
        }
        onPatched?.invoke()
    }
}


/* =====================================================================
 * 7) EINZELNE GMSCORE-/GOOGLE-HELFER (je eine Aufgabe, generisch)
 * ===================================================================== */

/** Nur die APK einbetten (ohne Properties). Liefert true, wenn Bytes geschrieben wurden. */
fun bundleGmsCoreApk(
    bundle: BundledApk = bundleGmsCorePatch,
    assetPath: String = bundle.assetPath,
): Boolean {
    val bytes = loadBundledApkBytes(bundle) ?: return false
    writeAsset(assetPath, bytes)
    return true
}

/** Nur die Properties-Datei für die Extension schreiben. */
fun writeBundledProperties(
    bundle: BundledApk = bundleGmsCorePatch,
    propertiesAsset: String = GMSCORE_PROPERTIES_ASSET,
): String {
    val text = buildString {
        appendLine("gmscore.package=${bundle.packageName}")
        appendLine("gmscore.asset=${bundle.assetPath}")
        appendLine("gmscore.fileName=${bundle.fileName}")
        appendLine("gmscore.version=${bundle.version}")
        appendLine("package=${bundle.packageName}")
        appendLine("asset=${bundle.assetPath}")
        appendLine("fileName=${bundle.fileName}")
        appendLine("version=${bundle.version}")
    }
    resourceFile(propertiesAsset, false).writeText(text)
    return text
}

private fun forEachMatchingMethod(
    fingerprints: List<Fingerprint>,
    required: Boolean,
    action: (app.morphe.patcher.util.proxy.mutableTypes.MutableMethod) -> Unit,
): Int {
    var count = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) error("Fingerprint nicht gefunden: $fingerprint")
        matches.forEach { match ->
            action(match.method)
            count++
        }
        fingerprint.clearMatch()
    }
    return count
}

/** GmsCore-Initialisierung vor einer Methode aufrufen (z.B. Application.onCreate). */
fun addGmsCoreInit(
    fingerprint: Fingerprint,
    javaClass: String = GMS_CORE_JAVA,
    javaMethod: String = "initGms",
) = patchInstallHook(fingerprint, javaClass, javaMethod)

/** Installations-Hook für die gebündelte GmsCore-APK vor einer Methode. */
fun addGmsCoreInstallHook(
    fingerprint: Fingerprint,
    javaClass: String = GMS_CORE_JAVA,
    javaMethod: String = "installBundledApk",
) = patchInstallHook(fingerprint, javaClass, javaMethod)

/** Generischer Hook: beliebige Java-Methode vor einer App-Methode ausführen. */
fun addCustomHook(
    fingerprint: Fingerprint,
    javaClass: String,
    javaMethod: String,
    required: Boolean = true,
) {
    val matches = fingerprint.matchAllOrNull().orEmpty()
    if (matches.isEmpty() && required) error("Hook-Fingerprint nicht gefunden: $fingerprint")
    matches.forEach { match ->
        runBefore(fingerprint, javaClass, javaMethod)
    }
}

/** GMS-Signaturprüfungen auf true/false patchen. */
fun patchGmsSignatureChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** GMS-Paketprüfungen (z.B. isPackageInstalled) auf true/false patchen. */
fun patchGmsPackageChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** GMS-Versionsprüfungen auf einen Erfolgswert patchen. */
fun patchGmsVersionChecks(
    fingerprints: List<Fingerprint>,
    successCode: Int = 0,
    required: Boolean = false,
): Int = patchGmsCoreAvailability(fingerprints, successCode, required)

/** GMS-Kontoprüfungen auf true/false patchen. */
fun patchGmsAccountChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** SafetyNet-/Play-Integrity-Prüfungen auf true/false patchen. */
fun patchGmsSafetyNetChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** GMS-Standortprüfungen auf true/false patchen. */
fun patchGmsLocationChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** GMS-Billing-Prüfungen auf true/false patchen. */
fun patchGmsBillingChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** GMS-Token-/Auth-Prüfungen auf true/false patchen. */
fun patchGmsTokenChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** GMS-Login-Prüfungen auf true/false patchen. */
fun patchGmsLoginChecks(
    fingerprints: List<Fingerprint>,
    value: Boolean = true,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, value, required)

/** Google-Login-Methoden entfernen: liefert je Rückgabetyp false/0/null oder return-void. */
fun removeGoogleLogin(
    fingerprints: List<Fingerprint>,
    required: Boolean = false,
): Int = forEachMatchingMethod(fingerprints, required) { method ->
    val smali = when (method.returnType) {
        "V" -> "return-void"
        "Z" -> "const/4 v0, 0x0\nreturn v0"
        "B", "C", "S", "I" -> "const/4 v0, 0x0\nreturn v0"
        "J", "D" -> "const-wide/16 v0, 0x0\nreturn-wide v0"
        "F" -> "const/4 v0, 0x0\nreturn v0"
        else -> "const/4 v0, 0x0\nreturn-object v0"
    }
    method.addInstructions(0, smali)
    log("Google-Login entfernt: ${method.name}")
}

/** Google-Login durch eine Java-Methode (z.B. MicroG-Login) ersetzen. */
fun replaceGoogleLoginWithGms(
    fingerprints: List<Fingerprint>,
    javaClass: String = GMS_CORE_JAVA,
    javaMethod: String = "loginWithGms",
    required: Boolean = false,
): Int {
    var count = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) error("Login-Fingerprint nicht gefunden: $fingerprint")
        matches.forEach { _ ->
            replaceWithJava(fingerprint, javaClass, javaMethod)
            count++
        }
        fingerprint.clearMatch()
    }
    log("Google-Login durch GMS ersetzt: $count")
    return count
}

/** Ersetzt Google-Paketnamen im ganzen Code durch den GMS-Paketnamen. */
fun replaceGooglePackageNames(
    oldPackage: String = "com.google.android.gms",
    newPackage: String = GMSCORE_PACKAGE,
    fingerprint: Fingerprint? = null,
): Int = if (fingerprint == null) {
    replaceString(oldPackage, newPackage)
} else {
    replaceString(oldPackage, newPackage, fingerprint)
}

/** Ersetzt typische Google-Play-Services-Texte durch MicroG/GmsCore-Texte. */
fun replaceGooglePlayServicesStrings(
    replacements: Map<String, String> = mapOf(
        "Google Play services" to "MicroG services",
        "Google Play Services" to "MicroG Services",
        "Google Play" to "MicroG",
    ),
    fingerprint: Fingerprint? = null,
): Int = replaceStrings(replacements, fingerprint)

/** Google-Kontoanforderungen (Methoden mit boolean) auf false patchen. */
fun removeGoogleAccountRequirements(
    fingerprints: List<Fingerprint>,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, false, required)

/** Google-Abhängigkeitsprüfungen (Methoden mit boolean) auf true patchen. */
fun removeGoogleDependencyChecks(
    fingerprints: List<Fingerprint>,
    required: Boolean = false,
): Int = patchBooleanFingerprints(fingerprints, true, required)

/* -------------------- Generische Fingerprint-Transformationen -------------------- */

fun patchFingerprintsReturnInt(
    fingerprints: List<Fingerprint>,
    value: Int,
    required: Boolean = false,
): Int = forEachMatchingMethod(fingerprints, required) { method ->
    if (method.returnType in setOf("I", "S", "B", "C")) {
        method.addInstructions(0, "const v0, $value\nreturn v0")
    }
}

fun patchFingerprintsReturnText(
    fingerprints: List<Fingerprint>,
    text: String,
    required: Boolean = false,
): Int = forEachMatchingMethod(fingerprints, required) { method ->
    if (isObject(method.returnType)) {
        method.addInstructions(0, "const-string v0, \"${smaliEscape(text)}\"\nreturn-object v0")
    }
}

fun patchFingerprintsReturnNull(
    fingerprints: List<Fingerprint>,
    required: Boolean = false,
): Int = forEachMatchingMethod(fingerprints, required) { method ->
    if (isObject(method.returnType)) {
        method.addInstructions(0, "const/4 v0, 0x0\nreturn-object v0")
    }
}

fun patchFingerprintsSkip(
    fingerprints: List<Fingerprint>,
    required: Boolean = false,
): Int = forEachMatchingMethod(fingerprints, required) { method ->
    if (method.returnType == "V") method.addInstructions(0, "return-void")
}

fun patchFingerprintsRunBefore(
    fingerprints: List<Fingerprint>,
    javaClass: String,
    javaMethod: String,
    required: Boolean = false,
): Int {
    var count = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) error("Fingerprint nicht gefunden: $fingerprint")
        matches.forEach { _ ->
            runBefore(fingerprint, javaClass, javaMethod)
            count++
        }
        fingerprint.clearMatch()
    }
    return count
}

fun patchFingerprintsReplaceWithJava(
    fingerprints: List<Fingerprint>,
    javaClass: String,
    javaMethod: String,
    required: Boolean = false,
): Int {
    var count = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) error("Fingerprint nicht gefunden: $fingerprint")
        matches.forEach { _ ->
            replaceWithJava(fingerprint, javaClass, javaMethod)
            count++
        }
        fingerprint.clearMatch()
    }
    return count
}

fun patchFingerprintsChangeResult(
    fingerprints: List<Fingerprint>,
    javaClass: String,
    javaMethod: String,
    required: Boolean = false,
): Int {
    var count = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) error("Fingerprint nicht gefunden: $fingerprint")
        matches.forEach { _ ->
            changeResult(fingerprint, javaClass, javaMethod)
            count++
        }
        fingerprint.clearMatch()
    }
    return count
}

fun patchFingerprintsReplaceString(
    fingerprints: List<Fingerprint>,
    oldText: String,
    newText: String,
    required: Boolean = false,
): Int {
    var count = 0
    fingerprints.forEach { fingerprint ->
        val matches = fingerprint.matchAllOrNull().orEmpty()
        if (matches.isEmpty() && required) error("Fingerprint nicht gefunden: $fingerprint")
        matches.forEach { _ ->
            replaceString(oldText, newText, fingerprint)
            count++
        }
        fingerprint.clearMatch()
    }
    return count
}

/** PairIP-Prüfungen neutralisieren (nur diese eine Aufgabe, kein Manifest/Assets). */
fun removePairipGoogleChecks(): Int {
    val before = pairipClassTypes().size
    neutralizePairipChecks()
    return before
}

/** Installationsdialog für die gebündelte APK direkt vor einer Methode öffnen. */
fun addGmsCoreInstallPrompt(
    fingerprint: Fingerprint,
    javaClass: String = GMS_CORE_JAVA,
    javaMethod: String = "installBundledApk",
): Unit = patchInstallHook(fingerprint, javaClass, javaMethod)

/* =====================================================================
 * 8) GMSCORE-MODULE / ADDONS (je Helfer genau eine Aufgabe, ohne dependsOn)
 * ===================================================================== */

/** GmsCore-Login vor einer Methode aufrufen (z.B. Google-Login-Button). */
fun addGmsCoreLoginHook(
    fingerprint: Fingerprint,
    javaClass: String = GMS_CORE_JAVA,
    javaMethod: String = "loginWithGms",
) = patchInstallHook(fingerprint, javaClass, javaMethod)

/** Hook für beliebigen GmsCore-Support-Aufruf vor allen Treffern. */
fun hookGmsCore(
    fingerprints: List<Fingerprint>,
    javaMethod: String = "initGms",
    javaClass: String = GMS_CORE_JAVA,
    required: Boolean = false,
): Int = patchFingerprintsRunBefore(fingerprints, javaClass, javaMethod, required)

/** Hook für GmsCore-Installation vor allen Treffern. */
fun hookGmsCoreInstall(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsRunBefore(fingerprints, GMS_CORE_JAVA, "installBundledApk", required)

/** Hook für GmsCore-Initialisierung vor allen Treffern. */
fun hookGmsCoreInit(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsRunBefore(fingerprints, GMS_CORE_JAVA, "initGms", required)

/** Hook für GmsCore-Login vor allen Treffern. */
fun hookGmsCoreLogin(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsRunBefore(fingerprints, GMS_CORE_JAVA, "loginWithGms", required)

/** Ersetzt alle Treffer durch den GmsCore-Login. */
fun replaceWithGmsCoreLogin(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsReplaceWithJava(fingerprints, GMS_CORE_JAVA, "loginWithGms", required)

fun patchGmsAuthChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsTasksChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsMapsChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsMessagingChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsFcmChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsAdsChecks(fingerprints: List<Fingerprint>, value: Boolean = false, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsAnalyticsChecks(fingerprints: List<Fingerprint>, value: Boolean = false, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsCrashlyticsChecks(fingerprints: List<Fingerprint>, value: Boolean = false, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsCastChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsNearbyChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsWearChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsDriveChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsConsentChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsPlayStoreChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsUpdateChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsReviewChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsRecaptchaChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsFirebaseChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsAppCheckChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsPlayIntegrityChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsInstallReferrerChecks(fingerprints: List<Fingerprint>, value: Boolean = true, required: Boolean = false): Int =
    patchBooleanFingerprints(fingerprints, value, required)

fun patchGmsLicenseChecks(fingerprints: List<Fingerprint>, successCode: Int = 0, required: Boolean = false): Int =
    patchFingerprintsReturnInt(fingerprints, successCode, required)

fun removeGoogleSignIn(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    removeGoogleLogin(fingerprints, required)

fun removeGoogleAccountPicker(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    removeGoogleLogin(fingerprints, required)

fun removeGooglePlayServicesDialogs(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayServicesErrorDialog(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayIntegrityCheck(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeRecaptcha(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleAds(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleAnalytics(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeCrashlytics(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeFirebaseInit(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGcmRegistration(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayBillingRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayLicenseCheck(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayInstallReferrer(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayStoreUpdateCheck(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeInAppReview(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removePlayStoreRatingPrompt(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleMapsRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleDriveRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleCastRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleNearbyRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleWearRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleConsentRequirement(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeGoogleCloudMessaging(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

fun removeFirebaseRemoteConfig(fingerprints: List<Fingerprint>, required: Boolean = false): Int =
    patchFingerprintsSkip(fingerprints, required)

/** Ersetzt Play-Store-URLs durch [newBase] (z.B. eigene App-Seite oder MicroG). */
fun replaceGoogleMarketUrls(
    newBase: String = "https://play.google.com/store/apps/details?id=",
    fingerprint: Fingerprint? = null,
): Int =
    replaceStrings(
        mapOf(
            "market://details?id=" to newBase,
            "https://play.google.com/store/apps/details?id=" to newBase,
            "http://play.google.com/store/apps/details?id=" to newBase,
        ),
        fingerprint,
    )

/** Ersetzt Google-GMS-Intent-Actions durch den Paketpräfix [newPackage]. */
fun replaceGmsIntentActions(
    newPackage: String = GMSCORE_PACKAGE,
    fingerprint: Fingerprint? = null,
): Int =
    replaceStrings(
        mapOf(
            "com.google.android.gms.common.SIGN_IN" to "$newPackage.common.SIGN_IN",
            "com.google.android.gms.auth.api.signin.ACTION_GOOGLE_SIGN_IN" to "$newPackage.auth.api.signin.ACTION_GOOGLE_SIGN_IN",
            "com.google.android.gms.location.LocationResult" to "$newPackage.location.LocationResult",
        ),
        fingerprint,
    )

/** Generischer Call-Fingerprint: findet App-Methoden, die die GMS-/Google-API aufrufen. */
fun gmsCallFingerprint(
    className: String,
    methodName: String,
    returnType: String? = null,
): Fingerprint = Fingerprint(
    filters = listOf(methodCall(definingClass = toType(className), name = methodName)),
    returnType = returnType?.let(::toType),
)

val gmsStartFingerprints: List<Fingerprint> = listOf(
    fingerprintByName("android.app.Application", "onCreate", emptyList()),
    fingerprintByName("android.app.Application", "attachBaseContext", listOf("android.content.Context")),
)
val gmsSignatureFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.common.internal.SignatureVerifier", "verify", "Z"),
    gmsCallFingerprint("com.google.android.gms.common.internal.SignatureVerifier", "verifySignatureMatches", "Z"),
    gmsCallFingerprint("com.google.android.gms.common.GoogleSignatureVerifier", "isGoogleSigned", "Z"),
)
val gmsPackageCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.common.GooglePlayServicesUtil", "isGooglePlayServicesAvailable", "Z"),
    gmsCallFingerprint("com.google.android.gms.common.GoogleApiAvailability", "isGooglePlayServicesAvailable", "Z"),
)
val gmsVersionCheckFingerprints: List<Fingerprint> = listOf(
    gmsCorePlayServicesUtilFingerprint,
    gmsCoreApiAvailabilityFingerprint,
    gmsCoreUtilLightFingerprint,
)
val gmsAccountCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignIn", "getLastSignedInAccount", "Z"),
    gmsCallFingerprint("com.google.android.gms.common.AccountUtils", "accountExists", "Z"),
)
val gmsTokenCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.GoogleAuthUtil", "getToken", "Z"),
    gmsCallFingerprint("com.google.android.gms.auth.GoogleAuthUtil", "getAccount", "Z"),
)
val gmsLoginCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignIn", "getLastSignedInAccount", "Z"),
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignIn", "hasPermissions", "Z"),
)
val gmsSafetyNetFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.safetynet.SafetyNetClient", "isAvailable", "Z"),
    gmsCallFingerprint("com.google.android.gms.safetynet.SafetyNet", "getClient", "Z"),
)
val gmsPlayIntegrityFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.integrity.IntegrityManager", "requestIntegrityToken", "Z"),
    gmsCallFingerprint("com.google.android.play.core.integrity.IntegrityTokenResponse", "token", "Z"),
)
val gmsLocationCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.location.LocationServices", "isAvailable", "Z"),
    gmsCallFingerprint("com.google.android.gms.location.LocationServices", "getFusedLocationProviderClient", "Z"),
)
val gmsBillingCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.android.billingclient.api.BillingClient", "isReady", "Z"),
    gmsCallFingerprint("com.android.billingclient.api.BillingClient", "queryPurchasesAsync", "Z"),
)
val gmsAuthCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignIn", "getLastSignedInAccount", "Z"),
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignInOptions", "getDefaultInstance", "Z"),
)
val gmsFirebaseCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.FirebaseApp", "isInitialized", "Z"),
    gmsCallFingerprint("com.google.firebase.FirebaseApp", "initializeApp", "Z"),
)
val gmsAdsCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.ads.MobileAds", "initialize", "Z"),
    gmsCallFingerprint("com.google.android.gms.ads.AdView", "isLoaded", "Z"),
)
val gmsAnalyticsCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.analytics.FirebaseAnalytics", "getInstance", "Z"),
    gmsCallFingerprint("com.google.firebase.analytics.FirebaseAnalytics", "logEvent", "Z"),
)
val gmsCrashlyticsCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.crashlytics.FirebaseCrashlytics", "isCrashlyticsCollectionEnabled", "Z"),
    gmsCallFingerprint("com.google.firebase.crashlytics.FirebaseCrashlytics", "recordException", "Z"),
)
val gmsMapsCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.maps.GoogleMap", "isMyLocationEnabled", "Z"),
    gmsCallFingerprint("com.google.android.gms.maps.SupportMapFragment", "getMapAsync", "Z"),
)
val gmsMessagingCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.messaging.FirebaseMessaging", "isAutoInitEnabled", "Z"),
    gmsCallFingerprint("com.google.firebase.messaging.FirebaseMessaging", "getToken", "Z"),
)
val gmsPlayStoreCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.common.GooglePlayServicesUtil", "isGooglePlayStoreInstalled", "Z"),
    gmsCallFingerprint("com.google.android.gms.common.GoogleApiAvailability", "isGooglePlayServicesAvailable", "Z"),
)
val gmsUpdateCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.appupdate.AppUpdateManager", "isUpdateAvailable", "Z"),
    gmsCallFingerprint("com.google.android.play.core.appupdate.AppUpdateManager", "requestUpdateFlow", "Z"),
)
val gmsReviewCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.review.ReviewManager", "requestReviewFlow", "Z"),
    gmsCallFingerprint("com.google.android.play.core.review.ReviewManager", "launchReviewFlow", "Z"),
)
val gmsLicenseCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.vending.licensing.LicenseChecker", "checkAccess"),
    gmsCallFingerprint("com.google.android.vending.licensing.LicenseChecker", "checkAccess", "I"),
)
val gmsGoogleLoginFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignInClient", "getSignInIntent"),
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignInClient", "silentSignIn"),
    gmsCallFingerprint("com.google.android.gms.auth.GoogleAuthUtil", "getToken"),
)
val gmsGoogleAccountCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignIn", "getLastSignedInAccount", "Z"),
    gmsCallFingerprint("android.accounts.AccountManager", "getAccountsByType", "Z"),
)
val gmsGoogleDependencyCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.common.GoogleApiAvailability", "isGooglePlayServicesAvailable", "Z"),
    gmsCallFingerprint("com.google.android.gms.common.GooglePlayServicesUtil", "isGooglePlayServicesAvailable", "Z"),
)
val gmsRemoveGoogleSignInFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignInClient", "getSignInIntent"),
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignInClient", "silentSignIn"),
    gmsCallFingerprint("com.google.android.gms.auth.GoogleAuthUtil", "getToken"),
)
val gmsRemoveGoogleAccountPickerFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.common.AccountPicker", "newChooseAccountIntent"),
    gmsCallFingerprint("com.google.android.gms.auth.api.signin.GoogleSignInClient", "getSignInIntent"),
)
val gmsRemovePlayServicesDialogFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.common.GooglePlayServicesUtil", "getErrorDialog"),
    gmsCallFingerprint("com.google.android.gms.common.GooglePlayServicesUtil", "showErrorDialog"),
    gmsCallFingerprint("com.google.android.gms.common.GoogleApiAvailability", "getErrorDialog"),
)
val gmsRemovePlayIntegrityFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.integrity.IntegrityManager", "requestIntegrityToken"),
)
val gmsRemoveRecaptchaFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.safetynet.SafetyNetClient", "verifyWithRecaptcha"),
    gmsCallFingerprint("com.google.android.gms.safetynet.SafetyNet", "verify"),
)
val gmsRemoveAdsFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.ads.MobileAds", "initialize"),
    gmsCallFingerprint("com.google.android.gms.ads.AdView", "loadAd"),
    gmsCallFingerprint("com.google.android.gms.ads.AdRequest\$Builder", "build"),
)
val gmsRemoveAnalyticsFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.analytics.FirebaseAnalytics", "logEvent"),
    gmsCallFingerprint("com.google.firebase.analytics.FirebaseAnalytics", "setAnalyticsCollectionEnabled"),
)
val gmsRemoveCrashlyticsFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.crashlytics.FirebaseCrashlytics", "recordException"),
    gmsCallFingerprint("com.google.firebase.crashlytics.FirebaseCrashlytics", "log"),
)
val gmsRemoveFirebaseInitFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.FirebaseApp", "initializeApp"),
    gmsCallFingerprint("com.google.firebase.FirebaseApp", "getInstance"),
)
val gmsRemoveGcmFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.messaging.FirebaseMessaging", "getToken"),
    gmsCallFingerprint("com.google.firebase.messaging.FirebaseMessaging", "subscribeToTopic"),
    gmsCallFingerprint("com.google.android.gms.gcm.GoogleCloudMessaging", "register"),
)
val gmsRemoveBillingFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.android.billingclient.api.BillingClient", "queryPurchasesAsync"),
    gmsCallFingerprint("com.android.billingclient.api.BillingClient", "launchBillingFlow"),
)
val gmsRemoveLicenseFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.vending.licensing.LicenseChecker", "checkAccess"),
)
val gmsRemoveInstallReferrerFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.android.installreferrer.api.InstallReferrerClient", "startConnection"),
    gmsCallFingerprint("com.android.installreferrer.api.InstallReferrerClient", "getInstallReferrer"),
)
val gmsRemoveUpdateCheckFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.appupdate.AppUpdateManager", "requestUpdateFlow"),
    gmsCallFingerprint("com.google.android.play.core.appupdate.AppUpdateManager", "startUpdateFlowForResult"),
)
val gmsRemoveInAppReviewFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.review.ReviewManager", "requestReviewFlow"),
    gmsCallFingerprint("com.google.android.play.core.review.ReviewManager", "launchReviewFlow"),
)
val gmsRemoveRatingPromptFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.play.core.review.ReviewManager", "launchReviewFlow"),
    gmsCallFingerprint("android.content.Intent", "ACTION_VIEW"),
)
val gmsRemoveMapsRequirementFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.maps.SupportMapFragment", "getMapAsync"),
    gmsCallFingerprint("com.google.android.gms.maps.MapFragment", "getMapAsync"),
)
val gmsRemoveDriveRequirementFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.drive.Drive", "getDriveClient"),
    gmsCallFingerprint("com.google.android.gms.drive.DriveClient", "newOpenFileActivityIntentSender"),
)
val gmsRemoveCastRequirementFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.cast.framework.CastContext", "getInstance"),
    gmsCallFingerprint("com.google.android.gms.cast.framework.CastButtonIntent", "createIntent"),
)
val gmsRemoveNearbyRequirementFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.nearby.Nearby", "getConnectionsClient"),
    gmsCallFingerprint("com.google.android.gms.nearby.connection.ConnectionsClient", "startAdvertising"),
)
val gmsRemoveWearRequirementFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.gms.wearable.Wearable", "getDataClient"),
    gmsCallFingerprint("com.google.android.gms.wearable.Wearable", "getMessageClient"),
)
val gmsRemoveConsentRequirementFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.android.ump.ConsentInformation", "canRequestAds"),
    gmsCallFingerprint("com.google.android.ump.UserMessagingPlatform", "loadAndShowConsentFormIfRequired"),
)
val gmsRemoveRemoteConfigFingerprints: List<Fingerprint> = listOf(
    gmsCallFingerprint("com.google.firebase.remoteconfig.FirebaseRemoteConfig", "fetchAndActivate"),
    gmsCallFingerprint("com.google.firebase.remoteconfig.FirebaseRemoteConfig", "getString"),
)


/** Liest die Application-Klasse aus dem Manifest und liefert Start-Fingerprints dafür. */
fun gmsManifestApplicationStartFingerprints(): List<Fingerprint> {
    val result = mutableListOf<Fingerprint>()
    try {
        resourceXml("AndroidManifest.xml").use { xml ->
            val root = xml.root
            val packageName = root.attribute("package") ?: ""
            val application = root.children("application").firstOrNull() ?: return@use
            val name = application.attribute("android:name") ?: return@use
            val fullName = when {
                name.startsWith(".") -> packageName + name
                !name.contains('.') -> "$packageName.$name"
                else -> name
            }
            val dexType = "L" + fullName.replace('.', '/') + ";"
            result += Fingerprint(
                definingClass = dexType,
                name = "onCreate",
                returnType = "V",
                parameters = emptyList(),
            )
            result += Fingerprint(
                definingClass = dexType,
                name = "attachBaseContext",
                returnType = "V",
                parameters = listOf("Landroid/content/Context;"),
            )
        }
    } catch (_: Throwable) {
    }
    return result
}

/**
 * Argument-Factory fuer [enableGmscorePatch]. Alle Werte werden hier gesetzt,
 * der Patch selbst nimmt nur noch [bundle] und [args].
 *
 *     val args = gmsCoreArgs(
 *         startFingerprints = listOf(fingerprintByName("works.jubilee.timetree.TimeTreeApplication", "onCreate", listOf())),
 *         googleLoginFingerprints = listOf(fingerprintByName("com.example.app.LoginActivity", "signInWithGoogle")),
 *         googleLoginAction = "replace",
 *         replacePackagesInCode = true,
 *         replaceGoogleTexts = true,
 *     )
 *     val gms = enableGmscorePatch(bundle = bundleGmsCorePatch(version = "5.1.0", download = true), args = args)
 *     val noBundle = enableGmscorePatch(bundle = null, args = gmsCoreArgs(startFingerprints = listOf(...)))
 */
open class GmsCoreArgs(
    val name: String = "Enable GmsCore",
    val description: String = "Use GmsCore/MicroG as Google Play services replacement",
    val default: Boolean = true,
    val compatibility: Compatibility? = null,
    val packageName: String = GMSCORE_PACKAGE,
    val gmsPackageNames: List<String> = listOf("com.google.android.gms", "com.android.vending"),
    val propertiesAsset: String = GMSCORE_PROPERTIES_ASSET,
    val extraAssets: Map<String, ByteArray> = emptyMap(),
    val extendExtension: Boolean = true,
    val startFingerprints: List<Fingerprint> = gmsStartFingerprints,
    val startRequired: Boolean = false,
    val availabilityFingerprints: List<Fingerprint> = gmsCoreAvailabilityFingerprints,
    val successCode: Int = 0,
    val patchAvailability: Boolean = true,
    val availabilityRequired: Boolean = false,
    val signatureFingerprints: List<Fingerprint> = gmsSignatureFingerprints,
    val patchSignatureChecks: Boolean = true,
    val signatureValue: Boolean = true,
    val signatureRequired: Boolean = false,
    val packageCheckFingerprints: List<Fingerprint> = gmsPackageCheckFingerprints,
    val versionCheckFingerprints: List<Fingerprint> = gmsVersionCheckFingerprints,
    val accountCheckFingerprints: List<Fingerprint> = gmsAccountCheckFingerprints,
    val tokenCheckFingerprints: List<Fingerprint> = gmsTokenCheckFingerprints,
    val loginCheckFingerprints: List<Fingerprint> = gmsLoginCheckFingerprints,
    val safetyNetFingerprints: List<Fingerprint> = gmsSafetyNetFingerprints,
    val playIntegrityFingerprints: List<Fingerprint> = gmsPlayIntegrityFingerprints,
    val locationCheckFingerprints: List<Fingerprint> = gmsLocationCheckFingerprints,
    val billingCheckFingerprints: List<Fingerprint> = gmsBillingCheckFingerprints,
    val authCheckFingerprints: List<Fingerprint> = gmsAuthCheckFingerprints,
    val firebaseCheckFingerprints: List<Fingerprint> = gmsFirebaseCheckFingerprints,
    val adsCheckFingerprints: List<Fingerprint> = gmsAdsCheckFingerprints,
    val analyticsCheckFingerprints: List<Fingerprint> = gmsAnalyticsCheckFingerprints,
    val crashlyticsCheckFingerprints: List<Fingerprint> = gmsCrashlyticsCheckFingerprints,
    val mapsCheckFingerprints: List<Fingerprint> = gmsMapsCheckFingerprints,
    val messagingCheckFingerprints: List<Fingerprint> = gmsMessagingCheckFingerprints,
    val playStoreCheckFingerprints: List<Fingerprint> = gmsPlayStoreCheckFingerprints,
    val updateCheckFingerprints: List<Fingerprint> = gmsUpdateCheckFingerprints,
    val reviewCheckFingerprints: List<Fingerprint> = gmsReviewCheckFingerprints,
    val licenseCheckFingerprints: List<Fingerprint> = gmsLicenseCheckFingerprints,
    val checksRequired: Boolean = false,
    val googleLoginFingerprints: List<Fingerprint> = gmsGoogleLoginFingerprints,
    val googleLoginAction: String = "remove",
    val googleLoginJavaClass: String = GMS_CORE_JAVA,
    val googleLoginJavaMethod: String = "loginWithGms",
    val googleAccountCheckFingerprints: List<Fingerprint> = gmsGoogleAccountCheckFingerprints,
    val googleDependencyCheckFingerprints: List<Fingerprint> = gmsGoogleDependencyCheckFingerprints,
    val replaceOldPackage: String = "com.google.android.gms",
    val replaceNewPackage: String = GMSCORE_PACKAGE,
    val replacePackagesInCode: Boolean = false,
    val replacePackageFingerprint: Fingerprint? = null,
    val replaceGoogleTexts: Boolean = false,
    val googleTextReplacements: Map<String, String> = mapOf(
        "Google Play services" to "MicroG services",
        "Google Play Services" to "MicroG services",
        "Google Play" to "MicroG",
    ),
    val textFingerprint: Fingerprint? = null,
    val replaceMarketUrls: Boolean = false,
    val marketUrlBase: String = "https://play.google.com/store/apps/details?id=",
    val replaceIntentActions: Boolean = false,
    val intentActionFingerprint: Fingerprint? = null,
    val removeGoogleSignInFingerprints: List<Fingerprint> = gmsRemoveGoogleSignInFingerprints,
    val removeGoogleAccountPickerFingerprints: List<Fingerprint> = gmsRemoveGoogleAccountPickerFingerprints,
    val removePlayServicesDialogFingerprints: List<Fingerprint> = gmsRemovePlayServicesDialogFingerprints,
    val removePlayIntegrityFingerprints: List<Fingerprint> = gmsRemovePlayIntegrityFingerprints,
    val removeRecaptchaFingerprints: List<Fingerprint> = gmsRemoveRecaptchaFingerprints,
    val removeAdsFingerprints: List<Fingerprint> = gmsRemoveAdsFingerprints,
    val removeAnalyticsFingerprints: List<Fingerprint> = gmsRemoveAnalyticsFingerprints,
    val removeCrashlyticsFingerprints: List<Fingerprint> = gmsRemoveCrashlyticsFingerprints,
    val removeFirebaseInitFingerprints: List<Fingerprint> = gmsRemoveFirebaseInitFingerprints,
    val removeGcmFingerprints: List<Fingerprint> = gmsRemoveGcmFingerprints,
    val removeBillingFingerprints: List<Fingerprint> = gmsRemoveBillingFingerprints,
    val removeLicenseFingerprints: List<Fingerprint> = gmsRemoveLicenseFingerprints,
    val removeInstallReferrerFingerprints: List<Fingerprint> = gmsRemoveInstallReferrerFingerprints,
    val removeUpdateCheckFingerprints: List<Fingerprint> = gmsRemoveUpdateCheckFingerprints,
    val removeInAppReviewFingerprints: List<Fingerprint> = gmsRemoveInAppReviewFingerprints,
    val removeRatingPromptFingerprints: List<Fingerprint> = gmsRemoveRatingPromptFingerprints,
    val removeMapsRequirementFingerprints: List<Fingerprint> = gmsRemoveMapsRequirementFingerprints,
    val removeDriveRequirementFingerprints: List<Fingerprint> = gmsRemoveDriveRequirementFingerprints,
    val removeCastRequirementFingerprints: List<Fingerprint> = gmsRemoveCastRequirementFingerprints,
    val removeNearbyRequirementFingerprints: List<Fingerprint> = gmsRemoveNearbyRequirementFingerprints,
    val removeWearRequirementFingerprints: List<Fingerprint> = gmsRemoveWearRequirementFingerprints,
    val removeConsentRequirementFingerprints: List<Fingerprint> = gmsRemoveConsentRequirementFingerprints,
    val removeRemoteConfigFingerprints: List<Fingerprint> = gmsRemoveRemoteConfigFingerprints,
    val removalRequired: Boolean = false,
    val pairip: Boolean = false,
    val pairipFieldTableName: String = "",
    val pairipKeepLicenseCheck: Boolean = true,
    val pairipKeepSignatureCheck: Boolean = true,
    val pairipFixManifest: Boolean = false,
    val onPatched: (() -> Unit)? = null,
) {

    fun copy(
        name: String = this.name,
        description: String = this.description,
        default: Boolean = this.default,
        compatibility: Compatibility? = this.compatibility,
        packageName: String = this.packageName,
        gmsPackageNames: List<String> = this.gmsPackageNames,
        propertiesAsset: String = this.propertiesAsset,
        extraAssets: Map<String, ByteArray> = this.extraAssets,
        extendExtension: Boolean = this.extendExtension,
        startFingerprints: List<Fingerprint> = this.startFingerprints,
        startRequired: Boolean = this.startRequired,
        availabilityFingerprints: List<Fingerprint> = this.availabilityFingerprints,
        successCode: Int = this.successCode,
        patchAvailability: Boolean = this.patchAvailability,
        availabilityRequired: Boolean = this.availabilityRequired,
        signatureFingerprints: List<Fingerprint> = this.signatureFingerprints,
        patchSignatureChecks: Boolean = this.patchSignatureChecks,
        signatureValue: Boolean = this.signatureValue,
        signatureRequired: Boolean = this.signatureRequired,
        packageCheckFingerprints: List<Fingerprint> = this.packageCheckFingerprints,
        versionCheckFingerprints: List<Fingerprint> = this.versionCheckFingerprints,
        accountCheckFingerprints: List<Fingerprint> = this.accountCheckFingerprints,
        tokenCheckFingerprints: List<Fingerprint> = this.tokenCheckFingerprints,
        loginCheckFingerprints: List<Fingerprint> = this.loginCheckFingerprints,
        safetyNetFingerprints: List<Fingerprint> = this.safetyNetFingerprints,
        playIntegrityFingerprints: List<Fingerprint> = this.playIntegrityFingerprints,
        locationCheckFingerprints: List<Fingerprint> = this.locationCheckFingerprints,
        billingCheckFingerprints: List<Fingerprint> = this.billingCheckFingerprints,
        authCheckFingerprints: List<Fingerprint> = this.authCheckFingerprints,
        firebaseCheckFingerprints: List<Fingerprint> = this.firebaseCheckFingerprints,
        adsCheckFingerprints: List<Fingerprint> = this.adsCheckFingerprints,
        analyticsCheckFingerprints: List<Fingerprint> = this.analyticsCheckFingerprints,
        crashlyticsCheckFingerprints: List<Fingerprint> = this.crashlyticsCheckFingerprints,
        mapsCheckFingerprints: List<Fingerprint> = this.mapsCheckFingerprints,
        messagingCheckFingerprints: List<Fingerprint> = this.messagingCheckFingerprints,
        playStoreCheckFingerprints: List<Fingerprint> = this.playStoreCheckFingerprints,
        updateCheckFingerprints: List<Fingerprint> = this.updateCheckFingerprints,
        reviewCheckFingerprints: List<Fingerprint> = this.reviewCheckFingerprints,
        licenseCheckFingerprints: List<Fingerprint> = this.licenseCheckFingerprints,
        checksRequired: Boolean = this.checksRequired,
        googleLoginFingerprints: List<Fingerprint> = this.googleLoginFingerprints,
        googleLoginAction: String = this.googleLoginAction,
        googleLoginJavaClass: String = this.googleLoginJavaClass,
        googleLoginJavaMethod: String = this.googleLoginJavaMethod,
        googleAccountCheckFingerprints: List<Fingerprint> = this.googleAccountCheckFingerprints,
        googleDependencyCheckFingerprints: List<Fingerprint> = this.googleDependencyCheckFingerprints,
        replaceOldPackage: String = this.replaceOldPackage,
        replaceNewPackage: String = this.replaceNewPackage,
        replacePackagesInCode: Boolean = this.replacePackagesInCode,
        replacePackageFingerprint: Fingerprint? = this.replacePackageFingerprint,
        replaceGoogleTexts: Boolean = this.replaceGoogleTexts,
        googleTextReplacements: Map<String, String> = this.googleTextReplacements,
        textFingerprint: Fingerprint? = this.textFingerprint,
        replaceMarketUrls: Boolean = this.replaceMarketUrls,
        marketUrlBase: String = this.marketUrlBase,
        replaceIntentActions: Boolean = this.replaceIntentActions,
        intentActionFingerprint: Fingerprint? = this.intentActionFingerprint,
        removeGoogleSignInFingerprints: List<Fingerprint> = this.removeGoogleSignInFingerprints,
        removeGoogleAccountPickerFingerprints: List<Fingerprint> = this.removeGoogleAccountPickerFingerprints,
        removePlayServicesDialogFingerprints: List<Fingerprint> = this.removePlayServicesDialogFingerprints,
        removePlayIntegrityFingerprints: List<Fingerprint> = this.removePlayIntegrityFingerprints,
        removeRecaptchaFingerprints: List<Fingerprint> = this.removeRecaptchaFingerprints,
        removeAdsFingerprints: List<Fingerprint> = this.removeAdsFingerprints,
        removeAnalyticsFingerprints: List<Fingerprint> = this.removeAnalyticsFingerprints,
        removeCrashlyticsFingerprints: List<Fingerprint> = this.removeCrashlyticsFingerprints,
        removeFirebaseInitFingerprints: List<Fingerprint> = this.removeFirebaseInitFingerprints,
        removeGcmFingerprints: List<Fingerprint> = this.removeGcmFingerprints,
        removeBillingFingerprints: List<Fingerprint> = this.removeBillingFingerprints,
        removeLicenseFingerprints: List<Fingerprint> = this.removeLicenseFingerprints,
        removeInstallReferrerFingerprints: List<Fingerprint> = this.removeInstallReferrerFingerprints,
        removeUpdateCheckFingerprints: List<Fingerprint> = this.removeUpdateCheckFingerprints,
        removeInAppReviewFingerprints: List<Fingerprint> = this.removeInAppReviewFingerprints,
        removeRatingPromptFingerprints: List<Fingerprint> = this.removeRatingPromptFingerprints,
        removeMapsRequirementFingerprints: List<Fingerprint> = this.removeMapsRequirementFingerprints,
        removeDriveRequirementFingerprints: List<Fingerprint> = this.removeDriveRequirementFingerprints,
        removeCastRequirementFingerprints: List<Fingerprint> = this.removeCastRequirementFingerprints,
        removeNearbyRequirementFingerprints: List<Fingerprint> = this.removeNearbyRequirementFingerprints,
        removeWearRequirementFingerprints: List<Fingerprint> = this.removeWearRequirementFingerprints,
        removeConsentRequirementFingerprints: List<Fingerprint> = this.removeConsentRequirementFingerprints,
        removeRemoteConfigFingerprints: List<Fingerprint> = this.removeRemoteConfigFingerprints,
        removalRequired: Boolean = this.removalRequired,
        pairip: Boolean = this.pairip,
        pairipFieldTableName: String = this.pairipFieldTableName,
        pairipKeepLicenseCheck: Boolean = this.pairipKeepLicenseCheck,
        pairipKeepSignatureCheck: Boolean = this.pairipKeepSignatureCheck,
        pairipFixManifest: Boolean = this.pairipFixManifest,
        onPatched: (() -> Unit)? = this.onPatched,
    ): GmsCoreArgs = GmsCoreArgs(
        name = name,
        description = description,
        default = default,
        compatibility = compatibility,
        packageName = packageName,
        gmsPackageNames = gmsPackageNames,
        propertiesAsset = propertiesAsset,
        extraAssets = extraAssets,
        extendExtension = extendExtension,
        startFingerprints = startFingerprints,
        startRequired = startRequired,
        availabilityFingerprints = availabilityFingerprints,
        successCode = successCode,
        patchAvailability = patchAvailability,
        availabilityRequired = availabilityRequired,
        signatureFingerprints = signatureFingerprints,
        patchSignatureChecks = patchSignatureChecks,
        signatureValue = signatureValue,
        signatureRequired = signatureRequired,
        packageCheckFingerprints = packageCheckFingerprints,
        versionCheckFingerprints = versionCheckFingerprints,
        accountCheckFingerprints = accountCheckFingerprints,
        tokenCheckFingerprints = tokenCheckFingerprints,
        loginCheckFingerprints = loginCheckFingerprints,
        safetyNetFingerprints = safetyNetFingerprints,
        playIntegrityFingerprints = playIntegrityFingerprints,
        locationCheckFingerprints = locationCheckFingerprints,
        billingCheckFingerprints = billingCheckFingerprints,
        authCheckFingerprints = authCheckFingerprints,
        firebaseCheckFingerprints = firebaseCheckFingerprints,
        adsCheckFingerprints = adsCheckFingerprints,
        analyticsCheckFingerprints = analyticsCheckFingerprints,
        crashlyticsCheckFingerprints = crashlyticsCheckFingerprints,
        mapsCheckFingerprints = mapsCheckFingerprints,
        messagingCheckFingerprints = messagingCheckFingerprints,
        playStoreCheckFingerprints = playStoreCheckFingerprints,
        updateCheckFingerprints = updateCheckFingerprints,
        reviewCheckFingerprints = reviewCheckFingerprints,
        licenseCheckFingerprints = licenseCheckFingerprints,
        checksRequired = checksRequired,
        googleLoginFingerprints = googleLoginFingerprints,
        googleLoginAction = googleLoginAction,
        googleLoginJavaClass = googleLoginJavaClass,
        googleLoginJavaMethod = googleLoginJavaMethod,
        googleAccountCheckFingerprints = googleAccountCheckFingerprints,
        googleDependencyCheckFingerprints = googleDependencyCheckFingerprints,
        replaceOldPackage = replaceOldPackage,
        replaceNewPackage = replaceNewPackage,
        replacePackagesInCode = replacePackagesInCode,
        replacePackageFingerprint = replacePackageFingerprint,
        replaceGoogleTexts = replaceGoogleTexts,
        googleTextReplacements = googleTextReplacements,
        textFingerprint = textFingerprint,
        replaceMarketUrls = replaceMarketUrls,
        marketUrlBase = marketUrlBase,
        replaceIntentActions = replaceIntentActions,
        intentActionFingerprint = intentActionFingerprint,
        removeGoogleSignInFingerprints = removeGoogleSignInFingerprints,
        removeGoogleAccountPickerFingerprints = removeGoogleAccountPickerFingerprints,
        removePlayServicesDialogFingerprints = removePlayServicesDialogFingerprints,
        removePlayIntegrityFingerprints = removePlayIntegrityFingerprints,
        removeRecaptchaFingerprints = removeRecaptchaFingerprints,
        removeAdsFingerprints = removeAdsFingerprints,
        removeAnalyticsFingerprints = removeAnalyticsFingerprints,
        removeCrashlyticsFingerprints = removeCrashlyticsFingerprints,
        removeFirebaseInitFingerprints = removeFirebaseInitFingerprints,
        removeGcmFingerprints = removeGcmFingerprints,
        removeBillingFingerprints = removeBillingFingerprints,
        removeLicenseFingerprints = removeLicenseFingerprints,
        removeInstallReferrerFingerprints = removeInstallReferrerFingerprints,
        removeUpdateCheckFingerprints = removeUpdateCheckFingerprints,
        removeInAppReviewFingerprints = removeInAppReviewFingerprints,
        removeRatingPromptFingerprints = removeRatingPromptFingerprints,
        removeMapsRequirementFingerprints = removeMapsRequirementFingerprints,
        removeDriveRequirementFingerprints = removeDriveRequirementFingerprints,
        removeCastRequirementFingerprints = removeCastRequirementFingerprints,
        removeNearbyRequirementFingerprints = removeNearbyRequirementFingerprints,
        removeWearRequirementFingerprints = removeWearRequirementFingerprints,
        removeConsentRequirementFingerprints = removeConsentRequirementFingerprints,
        removeRemoteConfigFingerprints = removeRemoteConfigFingerprints,
        removalRequired = removalRequired,
        pairip = pairip,
        pairipFieldTableName = pairipFieldTableName,
        pairipKeepLicenseCheck = pairipKeepLicenseCheck,
        pairipKeepSignatureCheck = pairipKeepSignatureCheck,
        pairipFixManifest = pairipFixManifest,
        onPatched = onPatched,
    )
}

/** Fabrik fuer [GmsCoreArgs]. Als Wert und als Funktion nutzbar. */
class GmsCoreArgsFactory : GmsCoreArgs() {
    operator fun invoke(
        name: String = "Enable GmsCore",
        description: String = "Use GmsCore/MicroG as Google Play services replacement",
        default: Boolean = true,
        compatibility: Compatibility? = null,
        packageName: String = GMSCORE_PACKAGE,
        gmsPackageNames: List<String> = listOf("com.google.android.gms", "com.android.vending"),
        propertiesAsset: String = GMSCORE_PROPERTIES_ASSET,
        extraAssets: Map<String, ByteArray> = emptyMap(),
        extendExtension: Boolean = true,
        startFingerprints: List<Fingerprint> = gmsStartFingerprints,
        startRequired: Boolean = false,
        availabilityFingerprints: List<Fingerprint> = gmsCoreAvailabilityFingerprints,
        successCode: Int = 0,
        patchAvailability: Boolean = true,
        availabilityRequired: Boolean = false,
        signatureFingerprints: List<Fingerprint> = gmsSignatureFingerprints,
        patchSignatureChecks: Boolean = true,
        signatureValue: Boolean = true,
        signatureRequired: Boolean = false,
        packageCheckFingerprints: List<Fingerprint> = gmsPackageCheckFingerprints,
        versionCheckFingerprints: List<Fingerprint> = gmsVersionCheckFingerprints,
        accountCheckFingerprints: List<Fingerprint> = gmsAccountCheckFingerprints,
        tokenCheckFingerprints: List<Fingerprint> = gmsTokenCheckFingerprints,
        loginCheckFingerprints: List<Fingerprint> = gmsLoginCheckFingerprints,
        safetyNetFingerprints: List<Fingerprint> = gmsSafetyNetFingerprints,
        playIntegrityFingerprints: List<Fingerprint> = gmsPlayIntegrityFingerprints,
        locationCheckFingerprints: List<Fingerprint> = gmsLocationCheckFingerprints,
        billingCheckFingerprints: List<Fingerprint> = gmsBillingCheckFingerprints,
        authCheckFingerprints: List<Fingerprint> = gmsAuthCheckFingerprints,
        firebaseCheckFingerprints: List<Fingerprint> = gmsFirebaseCheckFingerprints,
        adsCheckFingerprints: List<Fingerprint> = gmsAdsCheckFingerprints,
        analyticsCheckFingerprints: List<Fingerprint> = gmsAnalyticsCheckFingerprints,
        crashlyticsCheckFingerprints: List<Fingerprint> = gmsCrashlyticsCheckFingerprints,
        mapsCheckFingerprints: List<Fingerprint> = gmsMapsCheckFingerprints,
        messagingCheckFingerprints: List<Fingerprint> = gmsMessagingCheckFingerprints,
        playStoreCheckFingerprints: List<Fingerprint> = gmsPlayStoreCheckFingerprints,
        updateCheckFingerprints: List<Fingerprint> = gmsUpdateCheckFingerprints,
        reviewCheckFingerprints: List<Fingerprint> = gmsReviewCheckFingerprints,
        licenseCheckFingerprints: List<Fingerprint> = gmsLicenseCheckFingerprints,
        checksRequired: Boolean = false,
        googleLoginFingerprints: List<Fingerprint> = gmsGoogleLoginFingerprints,
        googleLoginAction: String = "remove",
        googleLoginJavaClass: String = GMS_CORE_JAVA,
        googleLoginJavaMethod: String = "loginWithGms",
        googleAccountCheckFingerprints: List<Fingerprint> = gmsGoogleAccountCheckFingerprints,
        googleDependencyCheckFingerprints: List<Fingerprint> = gmsGoogleDependencyCheckFingerprints,
        replaceOldPackage: String = "com.google.android.gms",
        replaceNewPackage: String = GMSCORE_PACKAGE,
        replacePackagesInCode: Boolean = false,
        replacePackageFingerprint: Fingerprint? = null,
        replaceGoogleTexts: Boolean = false,
        googleTextReplacements: Map<String, String> = mapOf(
            "Google Play services" to "MicroG services",
            "Google Play Services" to "MicroG services",
            "Google Play" to "MicroG",
        ),
        textFingerprint: Fingerprint? = null,
        replaceMarketUrls: Boolean = false,
        marketUrlBase: String = "https://play.google.com/store/apps/details?id=",
        replaceIntentActions: Boolean = false,
        intentActionFingerprint: Fingerprint? = null,
        removeGoogleSignInFingerprints: List<Fingerprint> = gmsRemoveGoogleSignInFingerprints,
        removeGoogleAccountPickerFingerprints: List<Fingerprint> = gmsRemoveGoogleAccountPickerFingerprints,
        removePlayServicesDialogFingerprints: List<Fingerprint> = gmsRemovePlayServicesDialogFingerprints,
        removePlayIntegrityFingerprints: List<Fingerprint> = gmsRemovePlayIntegrityFingerprints,
        removeRecaptchaFingerprints: List<Fingerprint> = gmsRemoveRecaptchaFingerprints,
        removeAdsFingerprints: List<Fingerprint> = gmsRemoveAdsFingerprints,
        removeAnalyticsFingerprints: List<Fingerprint> = gmsRemoveAnalyticsFingerprints,
        removeCrashlyticsFingerprints: List<Fingerprint> = gmsRemoveCrashlyticsFingerprints,
        removeFirebaseInitFingerprints: List<Fingerprint> = gmsRemoveFirebaseInitFingerprints,
        removeGcmFingerprints: List<Fingerprint> = gmsRemoveGcmFingerprints,
        removeBillingFingerprints: List<Fingerprint> = gmsRemoveBillingFingerprints,
        removeLicenseFingerprints: List<Fingerprint> = gmsRemoveLicenseFingerprints,
        removeInstallReferrerFingerprints: List<Fingerprint> = gmsRemoveInstallReferrerFingerprints,
        removeUpdateCheckFingerprints: List<Fingerprint> = gmsRemoveUpdateCheckFingerprints,
        removeInAppReviewFingerprints: List<Fingerprint> = gmsRemoveInAppReviewFingerprints,
        removeRatingPromptFingerprints: List<Fingerprint> = gmsRemoveRatingPromptFingerprints,
        removeMapsRequirementFingerprints: List<Fingerprint> = gmsRemoveMapsRequirementFingerprints,
        removeDriveRequirementFingerprints: List<Fingerprint> = gmsRemoveDriveRequirementFingerprints,
        removeCastRequirementFingerprints: List<Fingerprint> = gmsRemoveCastRequirementFingerprints,
        removeNearbyRequirementFingerprints: List<Fingerprint> = gmsRemoveNearbyRequirementFingerprints,
        removeWearRequirementFingerprints: List<Fingerprint> = gmsRemoveWearRequirementFingerprints,
        removeConsentRequirementFingerprints: List<Fingerprint> = gmsRemoveConsentRequirementFingerprints,
        removeRemoteConfigFingerprints: List<Fingerprint> = gmsRemoveRemoteConfigFingerprints,
        removalRequired: Boolean = false,
        pairip: Boolean = false,
        pairipFieldTableName: String = "",
        pairipKeepLicenseCheck: Boolean = true,
        pairipKeepSignatureCheck: Boolean = true,
        pairipFixManifest: Boolean = false,
        onPatched: (() -> Unit)? = null,
    ): GmsCoreArgs = GmsCoreArgs(
        name = name,
        description = description,
        default = default,
        compatibility = compatibility,
        packageName = packageName,
        gmsPackageNames = gmsPackageNames,
        propertiesAsset = propertiesAsset,
        extraAssets = extraAssets,
        extendExtension = extendExtension,
        startFingerprints = startFingerprints,
        startRequired = startRequired,
        availabilityFingerprints = availabilityFingerprints,
        successCode = successCode,
        patchAvailability = patchAvailability,
        availabilityRequired = availabilityRequired,
        signatureFingerprints = signatureFingerprints,
        patchSignatureChecks = patchSignatureChecks,
        signatureValue = signatureValue,
        signatureRequired = signatureRequired,
        packageCheckFingerprints = packageCheckFingerprints,
        versionCheckFingerprints = versionCheckFingerprints,
        accountCheckFingerprints = accountCheckFingerprints,
        tokenCheckFingerprints = tokenCheckFingerprints,
        loginCheckFingerprints = loginCheckFingerprints,
        safetyNetFingerprints = safetyNetFingerprints,
        playIntegrityFingerprints = playIntegrityFingerprints,
        locationCheckFingerprints = locationCheckFingerprints,
        billingCheckFingerprints = billingCheckFingerprints,
        authCheckFingerprints = authCheckFingerprints,
        firebaseCheckFingerprints = firebaseCheckFingerprints,
        adsCheckFingerprints = adsCheckFingerprints,
        analyticsCheckFingerprints = analyticsCheckFingerprints,
        crashlyticsCheckFingerprints = crashlyticsCheckFingerprints,
        mapsCheckFingerprints = mapsCheckFingerprints,
        messagingCheckFingerprints = messagingCheckFingerprints,
        playStoreCheckFingerprints = playStoreCheckFingerprints,
        updateCheckFingerprints = updateCheckFingerprints,
        reviewCheckFingerprints = reviewCheckFingerprints,
        licenseCheckFingerprints = licenseCheckFingerprints,
        checksRequired = checksRequired,
        googleLoginFingerprints = googleLoginFingerprints,
        googleLoginAction = googleLoginAction,
        googleLoginJavaClass = googleLoginJavaClass,
        googleLoginJavaMethod = googleLoginJavaMethod,
        googleAccountCheckFingerprints = googleAccountCheckFingerprints,
        googleDependencyCheckFingerprints = googleDependencyCheckFingerprints,
        replaceOldPackage = replaceOldPackage,
        replaceNewPackage = replaceNewPackage,
        replacePackagesInCode = replacePackagesInCode,
        replacePackageFingerprint = replacePackageFingerprint,
        replaceGoogleTexts = replaceGoogleTexts,
        googleTextReplacements = googleTextReplacements,
        textFingerprint = textFingerprint,
        replaceMarketUrls = replaceMarketUrls,
        marketUrlBase = marketUrlBase,
        replaceIntentActions = replaceIntentActions,
        intentActionFingerprint = intentActionFingerprint,
        removeGoogleSignInFingerprints = removeGoogleSignInFingerprints,
        removeGoogleAccountPickerFingerprints = removeGoogleAccountPickerFingerprints,
        removePlayServicesDialogFingerprints = removePlayServicesDialogFingerprints,
        removePlayIntegrityFingerprints = removePlayIntegrityFingerprints,
        removeRecaptchaFingerprints = removeRecaptchaFingerprints,
        removeAdsFingerprints = removeAdsFingerprints,
        removeAnalyticsFingerprints = removeAnalyticsFingerprints,
        removeCrashlyticsFingerprints = removeCrashlyticsFingerprints,
        removeFirebaseInitFingerprints = removeFirebaseInitFingerprints,
        removeGcmFingerprints = removeGcmFingerprints,
        removeBillingFingerprints = removeBillingFingerprints,
        removeLicenseFingerprints = removeLicenseFingerprints,
        removeInstallReferrerFingerprints = removeInstallReferrerFingerprints,
        removeUpdateCheckFingerprints = removeUpdateCheckFingerprints,
        removeInAppReviewFingerprints = removeInAppReviewFingerprints,
        removeRatingPromptFingerprints = removeRatingPromptFingerprints,
        removeMapsRequirementFingerprints = removeMapsRequirementFingerprints,
        removeDriveRequirementFingerprints = removeDriveRequirementFingerprints,
        removeCastRequirementFingerprints = removeCastRequirementFingerprints,
        removeNearbyRequirementFingerprints = removeNearbyRequirementFingerprints,
        removeWearRequirementFingerprints = removeWearRequirementFingerprints,
        removeConsentRequirementFingerprints = removeConsentRequirementFingerprints,
        removeRemoteConfigFingerprints = removeRemoteConfigFingerprints,
        removalRequired = removalRequired,
        pairip = pairip,
        pairipFieldTableName = pairipFieldTableName,
        pairipKeepLicenseCheck = pairipKeepLicenseCheck,
        pairipKeepSignatureCheck = pairipKeepSignatureCheck,
        pairipFixManifest = pairipFixManifest,
        onPatched = onPatched,
    )
}

val gmsCoreArgs: GmsCoreArgsFactory = GmsCoreArgsFactory()

/** Fertige Default-Konstante für [enableGmscorePatch]. Einzelne Werte mit `.copy(...)` ändern. */
val GMS_CORE_ARGS: GmsCoreArgs = gmsCoreArgs()


/** Grosser generischer Patch mit genau zwei Parametern: [bundle] und [args]. */
fun enableGmscorePatch(
    bundle: BundledApk? = null,
    args: GmsCoreArgs = GmsCoreArgs(),
) = patch(name = args.name, description = args.description, default = args.default) {
    if (args.compatibility != null) compatibleWith(args.compatibility)
    if (args.extendExtension) extendWith("extensions/extension.mpe")
    if (args.pairip) dependsOn(pairipMergeDexPatch)
    execute {
        val effective = (bundle ?: bundleGmsCorePatch).copy(
            packageName = args.packageName,
            installOnStart = false,
        )
        if (bundle != null) {
            val embedded = bundleGmsCoreApk(effective, bundle.assetPath)
            if (!embedded && !bundle.optional) {
                error("${bundle.name} konnte nicht eingebettet werden")
            }
        } else {
            log("Kein GmsCore-Bundle angegeben: Extension prüft installiertes GmsCore oder öffnet die Downloadseite")
        }
        writeBundledProperties(effective, args.propertiesAsset)
        args.extraAssets.forEach { (path, bytes) -> writeAsset(path, bytes) }

        if (args.startFingerprints.isNotEmpty()) {
            hookGmsCore(args.startFingerprints, "ensureGmsCore", required = args.startRequired)
        }
        val manifestStarts = gmsManifestApplicationStartFingerprints()
        if (manifestStarts.isNotEmpty()) {
            hookGmsCore(manifestStarts, "ensureGmsCore", required = false)
        }
        if (args.pairip && isPairipPresent()) {
            neutralizePairipChecks()
            applyPairipRemoval(
                fieldTableName = args.pairipFieldTableName.ifBlank { null },
                keepLicenseCheck = args.pairipKeepLicenseCheck,
                keepSignatureCheck = args.pairipKeepSignatureCheck,
                fixManifest = args.pairipFixManifest,
            )
        }

        if (args.patchAvailability) {
            patchGmsCoreAvailability(args.availabilityFingerprints, args.successCode, args.availabilityRequired)
        }
        if (args.patchSignatureChecks && args.signatureFingerprints.isNotEmpty()) {
            patchGmsSignatureChecks(args.signatureFingerprints, args.signatureValue, args.signatureRequired)
        }
        if (args.packageCheckFingerprints.isNotEmpty()) {
            patchGmsPackageChecks(args.packageCheckFingerprints, true, args.checksRequired)
        }
        if (args.versionCheckFingerprints.isNotEmpty()) {
            patchGmsVersionChecks(args.versionCheckFingerprints, args.successCode, args.checksRequired)
        }
        if (args.accountCheckFingerprints.isNotEmpty()) {
            patchGmsAccountChecks(args.accountCheckFingerprints, true, args.checksRequired)
        }
        if (args.tokenCheckFingerprints.isNotEmpty()) {
            patchGmsTokenChecks(args.tokenCheckFingerprints, true, args.checksRequired)
        }
        if (args.loginCheckFingerprints.isNotEmpty()) {
            patchGmsLoginChecks(args.loginCheckFingerprints, true, args.checksRequired)
        }
        if (args.safetyNetFingerprints.isNotEmpty()) {
            patchGmsSafetyNetChecks(args.safetyNetFingerprints, true, args.checksRequired)
        }
        if (args.playIntegrityFingerprints.isNotEmpty()) {
            patchGmsPlayIntegrityChecks(args.playIntegrityFingerprints, true, args.checksRequired)
        }
        if (args.locationCheckFingerprints.isNotEmpty()) {
            patchGmsLocationChecks(args.locationCheckFingerprints, true, args.checksRequired)
        }
        if (args.billingCheckFingerprints.isNotEmpty()) {
            patchGmsBillingChecks(args.billingCheckFingerprints, true, args.checksRequired)
        }
        if (args.authCheckFingerprints.isNotEmpty()) {
            patchGmsAuthChecks(args.authCheckFingerprints, true, args.checksRequired)
        }
        if (args.firebaseCheckFingerprints.isNotEmpty()) {
            patchGmsFirebaseChecks(args.firebaseCheckFingerprints, true, args.checksRequired)
        }
        if (args.adsCheckFingerprints.isNotEmpty()) {
            patchGmsAdsChecks(args.adsCheckFingerprints, false, args.checksRequired)
        }
        if (args.analyticsCheckFingerprints.isNotEmpty()) {
            patchGmsAnalyticsChecks(args.analyticsCheckFingerprints, false, args.checksRequired)
        }
        if (args.crashlyticsCheckFingerprints.isNotEmpty()) {
            patchGmsCrashlyticsChecks(args.crashlyticsCheckFingerprints, false, args.checksRequired)
        }
        if (args.mapsCheckFingerprints.isNotEmpty()) {
            patchGmsMapsChecks(args.mapsCheckFingerprints, true, args.checksRequired)
        }
        if (args.messagingCheckFingerprints.isNotEmpty()) {
            patchGmsMessagingChecks(args.messagingCheckFingerprints, true, args.checksRequired)
        }
        if (args.playStoreCheckFingerprints.isNotEmpty()) {
            patchGmsPlayStoreChecks(args.playStoreCheckFingerprints, true, args.checksRequired)
        }
        if (args.updateCheckFingerprints.isNotEmpty()) {
            patchGmsUpdateChecks(args.updateCheckFingerprints, false, args.checksRequired)
        }
        if (args.reviewCheckFingerprints.isNotEmpty()) {
            patchGmsReviewChecks(args.reviewCheckFingerprints, true, args.checksRequired)
        }
        if (args.licenseCheckFingerprints.isNotEmpty()) {
            patchGmsLicenseChecks(args.licenseCheckFingerprints, args.successCode, args.checksRequired)
        }

        if (args.googleLoginFingerprints.isNotEmpty()) {
            when (args.googleLoginAction) {
                "remove" -> removeGoogleLogin(args.googleLoginFingerprints, args.checksRequired)
                "replace" -> replaceGoogleLoginWithGms(
                    args.googleLoginFingerprints, args.googleLoginJavaClass, args.googleLoginJavaMethod, args.checksRequired
                )
                "hook" -> patchFingerprintsRunBefore(
                    args.googleLoginFingerprints, args.googleLoginJavaClass, args.googleLoginJavaMethod, args.checksRequired
                )
                "none" -> log("Google-Login nicht gepatcht (Action none)")
                else -> error("Unbekannte googleLoginAction: ${args.googleLoginAction}")
            }
        }
        if (args.googleAccountCheckFingerprints.isNotEmpty()) {
            removeGoogleAccountRequirements(args.googleAccountCheckFingerprints, args.checksRequired)
        }
        if (args.googleDependencyCheckFingerprints.isNotEmpty()) {
            removeGoogleDependencyChecks(args.googleDependencyCheckFingerprints, args.checksRequired)
        }
        if (args.replacePackagesInCode) {
            replaceGooglePackageNames(args.replaceOldPackage, args.replaceNewPackage, args.replacePackageFingerprint)
        }
        if (args.replaceGoogleTexts) {
            replaceGooglePlayServicesStrings(args.googleTextReplacements, args.textFingerprint)
        }
        if (args.replaceMarketUrls) {
            replaceGoogleMarketUrls(args.marketUrlBase, args.textFingerprint)
        }
        if (args.replaceIntentActions) {
            replaceGmsIntentActions(args.replaceNewPackage, args.intentActionFingerprint)
        }

        removeGoogleSignIn(args.removeGoogleSignInFingerprints, args.removalRequired)
        removeGoogleAccountPicker(args.removeGoogleAccountPickerFingerprints, args.removalRequired)
        removeGooglePlayServicesDialogs(args.removePlayServicesDialogFingerprints, args.removalRequired)
        removePlayIntegrityCheck(args.removePlayIntegrityFingerprints, args.removalRequired)
        removeRecaptcha(args.removeRecaptchaFingerprints, args.removalRequired)
        removeGoogleAds(args.removeAdsFingerprints, args.removalRequired)
        removeGoogleAnalytics(args.removeAnalyticsFingerprints, args.removalRequired)
        removeCrashlytics(args.removeCrashlyticsFingerprints, args.removalRequired)
        removeFirebaseInit(args.removeFirebaseInitFingerprints, args.removalRequired)
        removeGoogleCloudMessaging(args.removeGcmFingerprints, args.removalRequired)
        removePlayBillingRequirement(args.removeBillingFingerprints, args.removalRequired)
        removePlayLicenseCheck(args.removeLicenseFingerprints, args.removalRequired)
        removePlayInstallReferrer(args.removeInstallReferrerFingerprints, args.removalRequired)
        removePlayStoreUpdateCheck(args.removeUpdateCheckFingerprints, args.removalRequired)
        removeInAppReview(args.removeInAppReviewFingerprints, args.removalRequired)
        removePlayStoreRatingPrompt(args.removeRatingPromptFingerprints, args.removalRequired)
        removeGoogleMapsRequirement(args.removeMapsRequirementFingerprints, args.removalRequired)
        removeGoogleDriveRequirement(args.removeDriveRequirementFingerprints, args.removalRequired)
        removeGoogleCastRequirement(args.removeCastRequirementFingerprints, args.removalRequired)
        removeGoogleNearbyRequirement(args.removeNearbyRequirementFingerprints, args.removalRequired)
        removeGoogleWearRequirement(args.removeWearRequirementFingerprints, args.removalRequired)
        removeGoogleConsentRequirement(args.removeConsentRequirementFingerprints, args.removalRequired)
        removeFirebaseRemoteConfig(args.removeRemoteConfigFingerprints, args.removalRequired)

        args.onPatched?.invoke()
    }
}
