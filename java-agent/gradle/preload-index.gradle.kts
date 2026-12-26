// Applied by agents/all, which sets extra["preloadLoweredClasses"] (the directory the lowering wrote) and
// extra["preloadLoweredBy"] (the task that wrote it).
//
// Writes META-INF/ohmyrasp/preload/java21.txt: the binary name of every class of the agent as lowered, the stand-in
// classes the lowering added (under io/ohmyrasp/agent/lowered/) among them, of each :shared class those reach,
// directly or through other :shared classes, and of each ASM class those use, under the name the JAR relocates it
// to. The agent's entry loads and initialises each of them before it registers a transformer
// (io.ohmyrasp.agent.util.Preload), so no hook and no transformer loads a class of ours for the first time inside
// an instrumented JDK call, where loading a class can re-enter the hook. Left out: the launcher package (loaded
// before the agent starts) and the agent's entry class (the system class loader defines it before the agent appends
// its JAR to the bootstrap search). The rule-cases probe fails when a class of ours loads during an operation.
import java.util.zip.ZipFile

/**
 * The classes a class file names in its constant pool, by internal name: class entries, the types in field and method
 * descriptors (of member references, invokedynamic sites and method types), and string constants that spell an agent
 * class's name (a class loaded by name, or the owner a visitor writes into the code it injects). An object, so the
 * task action captures no script.
 */
object PreloadClassRefs {
    fun of(bytes: ByteArray): Set<String> {
        val input = java.io.DataInputStream(bytes.inputStream())
        input.skipBytes(8)
        val count = input.readUnsignedShort()
        val utf8 = arrayOfNulls<String>(count)
        val classIndexes = mutableListOf<Int>()
        val descriptorIndexes = mutableListOf<Int>()
        val stringIndexes = mutableListOf<Int>()
        var i = 1
        while (i < count) {
            when (val tag = input.readUnsignedByte()) {
                1 -> utf8[i] = input.readUTF()
                7 -> classIndexes += input.readUnsignedShort()
                8 -> stringIndexes += input.readUnsignedShort()
                16 -> descriptorIndexes += input.readUnsignedShort()
                19, 20 -> input.skipBytes(2)
                3, 4 -> input.skipBytes(4)
                5, 6 -> { input.skipBytes(8); i++ }
                9, 10, 11, 17, 18 -> input.skipBytes(4)
                12 -> { input.skipBytes(2); descriptorIndexes += input.readUnsignedShort() }
                15 -> input.skipBytes(3)
                else -> error("constant pool tag $tag")
            }
            i++
        }
        val names = mutableSetOf<String>()
        for (index in classIndexes) utf8[index]?.let { names += it.trimStart('[').removePrefix("L").removeSuffix(";") }
        for (index in descriptorIndexes) utf8[index]?.let { d -> Regex("L([^;]+);").findAll(d).forEach { names += it.groupValues[1] } }
        for (index in stringIndexes) utf8[index]?.let { text ->
            if (Regex("io[./]ohmyrasp[./]agent[./][A-Za-z0-9_$./]+").matches(text)) names += text.replace('.', '/')
        }
        return names
    }
}

@Suppress("UNCHECKED_CAST")
val loweredClasses = extra["preloadLoweredClasses"] as Provider<Directory>
// The class the launcher starts: the system class loader defines it before the agent appends its JAR to the
// bootstrap search, so loading it again there would define a second, unused copy.
val entryClass = "io/ohmyrasp/agent/OhMyRaspAgent.class"
val preloadDir = layout.buildDirectory.dir("generated/preload-index")
val runtimeJars = configurations.named("agentRuntime").map { classpath -> classpath.filter { it.name.endsWith(".jar") } }
val ownClassesTask = extra["preloadLoweredBy"] as String

val generatePreloadIndex = tasks.register("generatePreloadIndex") {
    group = "build"
    description = "Lists the classes the agent loads before it registers a transformer."
    val jarsOnClasspath = runtimeJars
    val own = loweredClasses
    val output = preloadDir
    val entry = entryClass
    inputs.files(jarsOnClasspath).withPropertyName("runtimeJars")
    inputs.dir(own).withPropertyName("ownClasses")
    outputs.dir(output)
    dependsOn(tasks.named(ownClassesTask))
    doLast {
        val asmPrefix = "org/objectweb/asm/"
        fun ours(path: String) = path.startsWith("io/ohmyrasp/agent/") && !path.startsWith("io/ohmyrasp/agent/launch/") &&
            !path.startsWith("io/ohmyrasp/agent/shaded/") && !path.endsWith("module-info") &&
            !path.endsWith("package-info") && "$path.class" != entry
        val classes = mutableMapOf<String, ByteArray>()   // ours, by internal name
        val asm = mutableMapOf<String, ByteArray>()       // ASM, by internal name
        val jars = jarsOnClasspath.get().files
        check(jars.any { it.name == "ohmyrasp-agent-shared.jar" }) { "no :shared JAR on the runtime classpath: $jars" }
        for (jar in jars) ZipFile(jar).use { zip ->
            for (e in zip.entries()) {
                if (e.isDirectory || !e.name.endsWith(".class")) continue
                val name = e.name.removeSuffix(".class")
                val target = when {
                    jar.name in setOf("ohmyrasp-agent-shared.jar", "ohmyrasp-agent-core.jar") && ours(name) -> classes
                    name.startsWith(asmPrefix) -> asm
                    else -> null
                } ?: continue
                target[name] = zip.getInputStream(e).use { it.readBytes() }
            }
        }
        val root = own.get().asFile
        check(root.resolve(entry).isFile) { "the entry class $entry is not in $root" }
        val sharedClasses = classes.keys.toSet()
        val moduleClasses = mutableSetOf<String>()
        root.walkTopDown().filter { it.isFile && it.name.endsWith(".class") }.forEach {
            val name = it.relativeTo(root).invariantSeparatorsPath.removeSuffix(".class")
            if (ours(name)) {
                classes[name] = it.readBytes()
                moduleClasses += name
            }
        }
        // Only the :shared classes the agent's classes name, and those they name in turn.
        val keep = moduleClasses.toMutableSet()
        val queue = ArrayDeque(moduleClasses)
        while (queue.isNotEmpty()) {
            for (ref in PreloadClassRefs.of(classes.getValue(queue.removeFirst()))) {
                if (ref in sharedClasses && keep.add(ref)) queue += ref
            }
        }
        classes.keys.retainAll(keep)
        // The ASM classes ours use, and what those use in turn.
        val asmUsed = sortedSetOf<String>()
        val pending = ArrayDeque(classes.values.flatMap { PreloadClassRefs.of(it) }.filter { it.startsWith(asmPrefix) })
        val unresolved = sortedSetOf<String>()
        while (pending.isNotEmpty()) {
            val next = pending.removeFirst()
            val bytes = asm[next]
            if (bytes == null) {
                unresolved += next
                continue
            }
            if (asmUsed.add(next)) pending += PreloadClassRefs.of(bytes).filter { it.startsWith(asmPrefix) && it !in asmUsed }
        }
        // A class ours (or ASM's own) names that no ASM JAR on the runtime classpath holds would fail to load at the
        // preload, or later in a hook: the build fails instead of leaving it off the list.
        check(unresolved.isEmpty()) { "ASM classes referenced but not on the runtime classpath: $unresolved" }
        val names = sortedSetOf<String>()
        classes.keys.forEach { names += it.replace('/', '.') }
        asmUsed.forEach { names += "io.ohmyrasp.agent.shaded.asm." + it.removePrefix(asmPrefix).replace('/', '.') }
        val file = output.get().file("META-INF/ohmyrasp/preload/java21.txt").asFile
        file.parentFile.mkdirs()
        file.writeText(names.joinToString("") { it + "\n" })
    }
}
