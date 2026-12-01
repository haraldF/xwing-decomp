// Statically recompiles WC_FLAT.EXE to C: every instruction's p-code becomes C operating on an
// emulated 8086 state (runtime/wc_rt.h): R[] holds Ghidra's register space, M[] 1 MB of memory.
//  - Each Ghidra function becomes "void F_<linear>(uint32_t at)", entered at any of its
//    instructions via a switch; branches inside it are gotos, anything else goes through run().
//  - Calls become C calls (the p-code still pushes the return address, and RET pops it).
//  - INT n becomes cpu_int(n); IN/OUT become port_in/port_out.
//  - Ghidra's 16-bit model sometimes sets CS to the instruction address rounded down to 64 KB;
//    those assignments get the instruction's real segment from the manifest instead.
//  - Like DOS, the runtime can load the program at any segment: values that came from MZ
//    relocations become "value + wc_reloc", and relocs.bin lists the relocated words in the image.
//    Code addresses in the generated C stay those of the 1000:0000 image (code_addr() maps).
// Writes <out>/seg_*.c (one per original segment), <out>/wc_dispatch.c, <out>/image.bin (the load
// image as relocated for 1000:0000) and <out>/relocs.bin (linear addresses of relocated words).
// Code reached only through pointers in data has no Ghidra function; list such entry points
// (linear, hex, one per line) in the optional entries file and they get recompiled too, along
// with any functions they call. The runtime reports such addresses ("npm run discover").
// X-Wing: the overlay sections run at their link addresses, loaded by the game's own overlay manager,
// and several share an address, so each is analysed as a program of its own (Snn.EXE, see src/xwing.ts)
// and recompiled at a virtual code address (0x200000 + nn * 0x40000 + its offset), into sec_snn_*.c and
// sec_snn_tables.c. Jumps and calls into the overlay area from anywhere else go through run(), where
// the runtime maps them to the section loaded there. The resident program's code addresses stay those
// of the 1000:0000 image.
// Args: <manifest folder> <output dir> [entries file] [hooks, hex, commas] [sweep]
//   (the program's manifest is <folder>/<program name without .EXE>.json)
//   or:  driver <output dir> <name> <entries file>  for an image of code the program loads at
//        runtime (a driver), imported at a 64 KB-aligned virtual segment: it is position independent
//        (CS comes from the register), and writes drv_<name>.c, .h and _tables.c.
//@category WC

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.SegmentedAddress;
import ghidra.program.model.address.SegmentedAddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

public class WcRecomp extends GhidraScript {

	private record Segment(int seg, long start, long end, String name, boolean overlay) {}

	private static final long ES = 0x100, CS = 0x102, SS = 0x104, DS = 0x106, SP = 0x10;
	private static final long IMAGE_BASE = 0x10000;

	private final List<Segment> segments = new ArrayList<>();
	private final Map<Long, String> entries = new HashMap<>(); // linear entry -> C function name
	private int csFixes, nearWrapFixes, fragmentSwitches, overrideFixes, relocConstants, farJumpFixes, iretFixes, codeReads, unhandled, bpFixes, pushReturns, xlatFixes;
	/** whether the instruction being translated is in an overlay */
	private boolean inOverlay;
	/** unique offset -> segment register the segment() producing it used (after override fixes) */
	private final Map<Long, Long> segRegOf = new HashMap<>();
	/** uniques computed by segment() (a segmented address) in the current instruction */
	private final Set<Long> segmented = new HashSet<>();
	/** (X-Wing) the segment register of the current instruction's memory operand when it uses 32-bit
	 * addressing (67h prefix), else null: Ghidra models [EAX] and the like as flat addresses, without the
	 * segment (FS/GS through a base register that is never set), and an indirect near jump through one
	 * to the bare offset. Section 22's sprite code jumps through `jmp word ptr cs:[eax]`. */
	private Long addr32Seg;
	private int addr32Fixes;

	private Long addr32Segment(Instruction ins) {
		byte[] b;
		try {
			b = ins.getBytes();
		}
		catch (Exception e) {
			return null;
		}
		boolean a32 = false;
		for (byte x : b) {
			int v = x & 0xff;
			if (v == 0x67) {
				a32 = true;
			}
			else if (v != 0x26 && v != 0x2e && v != 0x36 && v != 0x3e && v != 0x64 && v != 0x65 && v != 0x66 &&
					v != 0xf0 && v != 0xf2 && v != 0xf3) {
				break;
			}
		}
		String t = ins.toString();
		if (!a32 || !t.contains("[")) {
			return null;
		}
		Matcher m = Pattern.compile("\\b([CDEFGS]S):\\[").matcher(t);
		if (m.find()) {
			return switch (m.group(1)) {
				case "ES" -> ES; case "CS" -> CS; case "SS" -> SS; case "FS" -> 0x108L; case "GS" -> 0x10aL; default -> DS;
			};
		}
		// SS when EBP or ESP is the base ([EBP + 8], [EBP + EAX*2]), not as a scaled index ([EBP*2 + 0xd3c8])
		return Pattern.compile("\\[E[BS]P(?!\\*)").matcher(t).find() ? SS : DS;
	}

	/** A load or store address of a 32-bit addressing instruction, with its segment added. */
	private String addr32(Varnode addr, String value) {
		if (addr32Seg == null || (addr.isUnique() && segmented.contains(addr.getOffset()))) {
			return value;
		}
		addr32Fixes++;
		return "(rd(0x" + Long.toHexString(addr32Seg) + ", 2) * 16 + (" + value + ")) /* 32-bit address */";
	}
	/** unique offset -> address varnode it was loaded from, within the current instruction */
	private final Map<Long, Varnode> loadAddrOf = new HashMap<>();
	/** linear address of each relocated word -> its value (relocated for segment 1000) */
	private final TreeMap<Long, Integer> relocs = new TreeMap<>();
	/** relocated values within the instruction being translated */
	private Set<Long> relocValues = Set.of();
	/** A CALL's return offset as Ghidra pushes it (relative to its fake CS, the address rounded down to
	 * 64 KB) and the real one (relative to the instruction's segment), or -1: code that reads its return
	 * address (MSC's _setargv returns through it, the overlay manager's thunks find their section by it)
	 * needs the real one. */
	private long callNextFake = -1, callNextReal = -1;
	private boolean callFar;
	private int callNextFixes;

	/** Instructions before which the runtime's wc_hook(address) runs (script argument 4: hex, commas). */
	private final Set<Long> hooks = new HashSet<>();
	/** the hooks whose instruction was emitted (each must be: the summary lists the others) */
	private final Set<Long> hooked = new TreeSet<>();

	/** The program's data segment (DGROUP) at 1000:0000, or -1. */
	private int dgroup = -1;

	/** Section mode (X-Wing): this program's section, its range (linear, 1000:0000 image) and its virtual
	 * code address; -1 for the resident program. areaLo/areaHi: the overlay area, empty for drivers. */
	private int section = -1;
	private long secLo, secHi, secVirt, areaLo, areaHi;

	/** Code this program recompiles: its section's, or outside the overlay area (the resident program). */
	private boolean emitted(long linear) {
		return section >= 0 ? linear >= secLo && linear < secHi : !(linear >= areaLo && linear < areaHi);
	}

	/** Code in the overlay area that another program recompiles: the runtime finds the section loaded there. */
	private boolean dynamic(long linear) {
		return !emitted(linear) && linear >= areaLo && linear < areaHi;
	}

	/** A static transfer to code in the overlay area outside this program: through run(), at the runtime address. */
	private static String runDynamic(long target) {
		return "run((uint32_t)(0x" + Long.toHexString(target) + " + wc_reloc * 16));";
	}

	/** The program's manifest: <folder>/<program name without extension>.json. */
	static Path manifestPath(String arg, String program) {
		Path p = Path.of(arg);
		return Files.isDirectory(p) ? p.resolve(program.replaceAll("\\.[^.]*$", "") + ".json") : p;
	}

	/** What relocated constants add: the program's load segment minus 1000h, or a driver's load factor. */
	private String relocVar = "wc_reloc";

	/** Driver mode: the image's virtual segment, or -1 for the program itself. */
	private int driverSeg = -1;
	/** linear address -> length of each emitted instruction (driver mode: for the byte ranges) */
	private final TreeMap<Long, Integer> codeBytes = new TreeMap<>();
	/** (drivers) code pointer tables in the data: code address of the table -> its length in bytes */
	private final TreeMap<Long, Integer> driverTables = new TreeMap<>();

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args[0].equals("driver")) {
			runDriver(Path.of(args[1]), args[2], Path.of(args[3]), args.length > 4 ? Path.of(args[4]) : null);
			return;
		}
		JsonObject manifest = JsonParser.parseString(Files.readString(manifestPath(args[0], currentProgram.getName())))
				.getAsJsonObject();
		boolean sweep = java.util.Arrays.asList(args).subList(Math.min(3, args.length), args.length).contains("sweep");
		if (args.length > 3 && !args[3].equals("sweep")) {
			for (String h : args[3].split(",")) {
				if (!h.isBlank()) hooks.add(Long.parseLong(h.trim(), 16));
			}
		}
		Path out = Path.of(args[1]);
		Files.createDirectories(out);
		int load = loadSegment(manifest);
		if (manifest.has("dgroup") && !manifest.get("dgroup").isJsonNull()) {
			dgroup = load + manifest.get("dgroup").getAsInt();
		}
		if (load * 16L != IMAGE_BASE) {
			throw new IllegalStateException("expected the image at 1000:0000, not " + Integer.toHexString(load) + ":0000");
		}
		if (manifest.has("area")) {
			JsonObject area = manifest.getAsJsonObject("area");
			areaLo = (load + area.get("lo").getAsInt()) * 16L;
			areaHi = (load + area.get("hi").getAsInt()) * 16L;
		}
		JsonObject sec = manifest.has("section") && !manifest.get("section").isJsonNull()
				? manifest.getAsJsonObject("section") : null;
		if (sec != null) {
			section = sec.get("index").getAsInt();
			secLo = (load + sec.get("seg").getAsInt()) * 16L;
			secHi = secLo + sec.get("paras").getAsInt() * 16L;
			secVirt = sec.get("virt").getAsLong();
		}
		for (JsonElement e : manifest.getAsJsonArray("segments")) {
			JsonObject s = e.getAsJsonObject();
			String kind = s.get("kind").getAsString();
			if (kind.equals("code") || kind.equals("overlay") || kind.equals("stub")) {
				int seg = load + s.get("seg").getAsInt();
				segments.add(new Segment(seg, seg * 16L, seg * 16L + Math.max(s.get("size").getAsInt(), 1),
					s.get("name").getAsString(), kind.equals("overlay")));
			}
		}

		var relocIt = currentProgram.getRelocationTable().getRelocations();
		while (relocIt.hasNext()) {
			Address a = relocIt.next().getAddress();
			relocs.put(a.getOffset(), getShort(a) & 0xffff);
		}

		List<Function> functions = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (!emitted(f.getEntryPoint().getOffset())) {
				continue; // another program's (the resident program's, or an ancestor section's)
			}
			functions.add(f);
			entries.put(f.getEntryPoint().getOffset(), fname(f.getEntryPoint().getOffset()));
		}
		// Every overlay stub entry (a JMP FAR into its overlay) can be the target of a function
		// pointer, but Ghidra only made functions of those called directly.
		List<Long> seeds = new ArrayList<>();
		for (JsonElement e : manifest.getAsJsonArray("overlays")) {
			JsonObject o = e.getAsJsonObject();
			long stub = (load + o.get("stubSeg").getAsInt()) * 16L;
			for (JsonElement entry : o.getAsJsonArray("entries")) {
				seeds.add(stub + entry.getAsJsonObject().get("stubOffset").getAsInt());
			}
		}
		// (X-Wing) the resident program: every overlay thunk, which callers reach through far pointers too
		if (sec == null && manifest.has("sections")) {
			for (JsonElement e : manifest.getAsJsonArray("sections")) {
				for (JsonElement t : e.getAsJsonObject().getAsJsonArray("thunks")) {
					JsonObject th = t.getAsJsonObject();
					seeds.add((load + th.get("seg").getAsInt()) * 16L + th.get("off").getAsInt());
				}
			}
		}
		if (manifest.has("area")) {
			List<Long> pointed = farPointerTargets();
			seeds.addAll(pointed);
			println("WcRecomp: " + pointed.size() + " far pointers into this program's code segments");
			List<Long> runs = unrolledRuns();
			seeds.addAll(runs);
			println("WcRecomp: " + runs.size() + " unrolled runs, " + runDisp.size() + " instructions in them");
		}
		// (X-Wing) the resident program's code that sections far-call or jump to directly (cli.ts)
		if (sec == null && manifest.has("calls")) {
			for (JsonElement e : manifest.getAsJsonArray("calls")) {
				JsonObject t = e.getAsJsonObject();
				seeds.add((load + t.get("targetSeg").getAsInt()) * 16L + t.get("targetOff").getAsInt());
			}
		}
		if (sec != null) {
			for (JsonElement e : sec.getAsJsonArray("thunks")) {
				JsonObject t = e.getAsJsonObject();
				seeds.add((load + t.get("targetSeg").getAsInt()) * 16L + t.get("targetOff").getAsInt());
			}
			// (X-Wing) its code that descendant sections far-call or jump to directly (cli.ts)
			if (sec.has("calls")) {
				for (JsonElement e : sec.getAsJsonArray("calls")) {
					JsonObject t = e.getAsJsonObject();
					seeds.add((load + t.get("targetSeg").getAsInt()) * 16L + t.get("targetOff").getAsInt());
				}
			}
		}
		if (args.length > 2 && Files.exists(Path.of(args[2]))) {
			for (String line : Files.readAllLines(Path.of(args[2]))) {
				line = line.replaceAll("#.*", "").trim();
				if (!line.isEmpty()) {
					long e = Long.parseLong(line, 16);
					if (section >= 0 && e >= secVirt && e < secVirt + (secHi - secLo)) {
						seeds.add(secLo + e - secVirt); // a section's virtual code address
					}
					else if (section < 0 && e < 0x100000) { // not a driver's or a section's virtual address
						seeds.add(e);
					}
				}
			}
		}
		// Near calls and jumps that Ghidra sent 64 KB off: their real targets may not be decoded yet.
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			for (Address t : ins.getFlows()) {
				long real = nearTarget(ins, t);
				if (real != t.getOffset() && emitted(real)) {
					seeds.add(real);
					println("WcRecomp: near " + ins.getMnemonicString() + " at " + ins.getAddress() + " goes to " +
						Long.toHexString(real) + ", not " + t);
				}
			}
		}
		// Jumps, calls and fall-throughs of Ghidra's functions that lead out of every function (e.g. a
		// function that ends right before the code it falls into): decode those too.
		int gaps = 0;
		for (Function f : functions) {
			for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				List<Address> targets = new ArrayList<>();
				for (Address t : ins.getFlows()) {
					targets.add(linearToAddress(nearTarget(ins, t)));
				}
				if (ins.getFallThrough() != null) {
					targets.add(ins.getFallThrough());
				}
				for (long t : switchTargets(ins)) {
					targets.add(linearToAddress(t));
				}
				for (Address t : targets) {
					if (!recompiled(t) && currentProgram.getMemory().contains(t) && emitted(t.getOffset())) {
						seeds.add(t.getOffset());
						gaps++;
					}
				}
			}
		}
		println("WcRecomp: " + gaps + " targets of functions outside every function");

		nearWrapFixes = 0;
		List<Fragment> fragments = fragments(seeds);
		// Near calls through variables, in Ghidra's functions and the fragments decoded so far, until no new
		// targets turn up
		Set<Long> storedSeen = new HashSet<>();
		for (int round = 0; round < 8; round++) {
			List<Instruction> code = new ArrayList<>();
			currentProgram.getListing().getInstructions(true).forEach(code::add);
			fragments.forEach(fr -> code.addAll(fr.body));
			List<Long> more = new ArrayList<>();
			for (long t : storedCallTargets(code)) {
				if (storedSeen.add(t) && !recompiled(linearToAddress(t)) && emitted(t)) more.add(t);
			}
			if (more.isEmpty()) {
				break;
			}
			seeds.addAll(more);
			fragments = fragments(seeds);
		}
		println("WcRecomp: " + storedSeen.size() + " near call targets stored in variables");
		if (sweep) {
			List<Long> swept = sweepTargets(fragments);
			seeds.addAll(swept);
			fragments = fragments(seeds);
			println("WcRecomp: " + swept.size() + " entry points from a sweep over the code not decoded");
		}
		for (Fragment fr : fragments) {
			entries.put(fr.entry, fname(fr.entry));
		}

		Map<String, StringBuilder> files = new TreeMap<>();
		// linear address of every emitted instruction -> C function, for run()
		TreeMap<Long, String> owner = new TreeMap<>();
		monitor.initialize(functions.size());
		for (Function f : functions) {
			monitor.checkCancelled();
			monitor.incrementProgress(1);
			List<Instruction> body = new ArrayList<>();
			for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				body.add(ins);
			}
			long entry = f.getEntryPoint().getOffset();
			emitFunction(entry, fname(entry), f.getName() + " @ " + f.getEntryPoint(), body, fileFor(entry, files), owner);
		}
		for (Fragment fr : fragments) {
			emitFunction(fr.entry, fname(fr.entry), "discovered entry point @ " + fr.body.get(0).getAddress(), fr.body,
				fileFor(fr.entry, files), owner);
		}

		if (section >= 0) {
			writeSection(out, files, owner, functions.size(), fragments.size());
			return;
		}
		for (var e : files.entrySet()) {
			writeIfChanged(out.resolve(e.getKey()), withPrototypes(e.getValue().toString()));
		}
		// The build compiles every file here: remove those of segments that no longer have code.
		try (var old = Files.newDirectoryStream(out, "seg_*.c")) {
			for (Path p : old) {
				if (!files.containsKey(p.getFileName().toString())) {
					Files.delete(p);
				}
			}
		}
		writeHeaderAndDispatch(out, owner, manifest);
		writeImage(out);
		writeRelocs(out);
		println(String.format("WcRecomp: %d functions + %d discovered fragments, %d instructions in %d files; " +
			"%d CS fixes, %d near wrap fixes, %d segment override fixes, %d BP operands through SS, %d far jump fixes, %d IRET fixes, %d jumps by push and return, %d XLAT fixes, %d overlay code reads, " +
			"%d relocated constants, %d return offset fixes, %d unhandled p-code ops", functions.size(), fragments.size(), owner.size(),
			files.size(), csFixes, nearWrapFixes, overrideFixes, bpFixes, farJumpFixes, iretFixes, pushReturns, xlatFixes, codeReads, relocConstants,
			callNextFixes, unhandled));
		println("WcRecomp: " + addr32Fixes + " 32-bit addresses given their segment");
		TreeSet<Long> missing = new TreeSet<>(hooks);
		missing.removeAll(hooked);
		writeSummary(out.resolve("summary.json"), functions.size(), fragments.size(), owner.size(), missing);
		writeInstructions(out.resolve("instructions.txt"), 0, Long.MAX_VALUE, 0);
	}

	/** What cli.ts checks afterwards (a script's failure doesn't fail analyzeHeadless): written last.
	 * missingHooks: hooks (script argument 4) that aren't at an instruction, so never called. */
	private void writeSummary(Path file, int functions, int fragments, int instructions, Set<Long> missingHooks)
			throws Exception {
		Files.writeString(file, String.format("{ \"functions\": %d, \"fragments\": %d, \"instructions\": %d, " +
			"\"unhandled\": %d, \"missingHooks\": [%s] }\n", functions, fragments, instructions, unhandled,
			String.join(", ", missingHooks.stream().map(a -> "\"" + Long.toHexString(a) + "\"").toList())));
	}

	/**
	 * The emitted instructions, "start length" a line, start in entries.txt's addresses (link address + bias):
	 * discover refuses missing code inside one of them, a broken return address rather than code.
	 */
	private void writeInstructions(Path file, long lo, long hi, long bias) throws Exception {
		StringBuilder s = new StringBuilder();
		for (var e : codeBytes.subMap(lo, hi).entrySet()) {
			s.append(Long.toHexString(e.getKey() + bias)).append(' ').append(e.getValue()).append('\n');
		}
		writeIfChanged(file, s.toString());
	}

	private String secName() {
		return String.format("s%02d", section);
	}

	/** A section's C, its code addresses moved to its virtual ones, and its table of instructions. */
	private void writeSection(Path out, Map<String, StringBuilder> files, TreeMap<Long, String> owner, int functions,
			int fragments) throws Exception {
		String prefix = "sec_" + secName() + "_";
		Set<String> written = new HashSet<>();
		for (var e : files.entrySet()) {
			String file = prefix + e.getKey().replaceFirst("^seg_", "");
			written.add(file);
			writeIfChanged(out.resolve(file), sectionBiased(withPrototypes(e.getValue().toString())));
		}
		try (var old = Files.newDirectoryStream(out, prefix + "*.c")) {
			for (Path p : old) {
				String n = p.getFileName().toString();
				if (!written.contains(n) && !n.equals(prefix + "tables.c")) {
					Files.delete(p);
				}
			}
		}
		StringBuilder t = new StringBuilder("/* Generated by WcRecomp.java: section " + section + ". */\n");
		t.append("#include \"wc_rt.h\"\n\n");
		for (String fn : new TreeSet<>(owner.values())) {
			t.append("void ").append(fn).append("(uint32_t at);\n");
		}
		t.append("\nstatic const uint32_t addr[] = {\n");
		for (long a : owner.keySet()) t.append("0x").append(Long.toHexString(a)).append(",\n");
		t.append("};\nstatic void (*const func[])(uint32_t) = {\n");
		for (String fn : owner.values()) t.append(fn).append(",\n");
		t.append("};\n\nconst struct wc_section wc_sec_").append(section).append(" = { ").append(section)
				// six digits: not taken for code addresses by sectionBiased
				.append(String.format(", 0x%06x, 0x%06x", secLo, secHi - secLo))
				.append(", 0x").append(Long.toHexString(secVirt)).append(", ").append(owner.size()).append(", addr, func")
				// (X-Wing) the unrolled runs' area: the game generates the code there (dyncode.c interprets it)
				.append(runsLo < 0 ? ", 0, 0" : String.format(", 0x%06x, 0x%06x", secVirt + runsLo - secLo, secVirt + runsHi - secLo))
				.append(" };\n");
		writeIfChanged(out.resolve(prefix + "tables.c"), sectionBiased(t.toString()));
		println(String.format("WcRecomp: section %d: %d functions + %d fragments, %d instructions; %d CS fixes, " +
			"%d near wrap fixes, %d segment override fixes, %d relocated constants, %d return offset fixes, %d unhandled p-code ops",
			section, functions, fragments, owner.size(), csFixes, nearWrapFixes, overrideFixes, relocConstants, callNextFixes, unhandled));
		println("WcRecomp: " + addr32Fixes + " 32-bit addresses given their segment");
		writeSummary(out.resolve("summary_" + secName() + ".json"), functions, fragments, owner.size(), Set.of());
		writeInstructions(out.resolve("instructions_" + secName() + ".txt"), secLo, secHi, secVirt - secLo);
	}

	/** Code addresses in the section (0x..., F_..., L_..., P_... with 5 hex digits) moved to its virtual
	 * ones. Constants are emitted with a ULL suffix and stay as they are. */
	private String sectionBiased(String c) {
		Matcher m = Pattern.compile("\\b(0x|F_|L_|P_)([0-9a-f]{5})\\b").matcher(c);
		StringBuilder sb = new StringBuilder();
		while (m.find()) {
			long v = Long.parseLong(m.group(2), 16);
			String r = v >= secLo && v < secHi ? m.group(1) + Long.toHexString(v - secLo + secVirt) : m.group();
			m.appendReplacement(sb, r);
		}
		m.appendTail(sb);
		return sb.toString();
	}

	private void runDriver(Path out, String name, Path entriesFile, Path relFile) throws Exception {
		Files.createDirectories(out);
		Address start = currentProgram.getMinAddress();
		driverSeg = ((SegmentedAddress) start).getSegment();
		long virt = driverSeg * 16L;
		// A module DOS loaded (X-Wing's iMUSE engine and drivers): its relocated words (offsets) hold values
		// relative to its load factor, which the runtime keeps in wc_dreloc_<name>
		List<Integer> rel = new ArrayList<>();
		if (relFile != null && Files.exists(relFile)) {
			for (String line : Files.readAllLines(relFile)) {
				if (!line.isBlank()) {
					int off = Integer.parseInt(line.trim(), 16);
					rel.add(off);
					relocs.put(virt + off, getShort(start.add(off)) & 0xffff);
				}
			}
		}
		relocVar = "wc_dreloc_" + name;
		// A driver named after a segment past FFFFh (d1f000: Privateer's image leaves no room below 1 MB)
		// is imported at that segment's low 16 bits (F000), and its code addresses are moved up by the rest.
		long bias = name.matches("d[0-9a-f]+") ? Long.parseLong(name.substring(1), 16) * 16 - virt : 0;
		List<Function> functions = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			functions.add(f);
			entries.put(f.getEntryPoint().getOffset(), fname(f.getEntryPoint().getOffset()));
		}
		List<Long> seeds = new ArrayList<>();
		if (Files.exists(entriesFile)) {
			for (String line : Files.readAllLines(entriesFile)) {
				line = line.replaceAll("#.*", "").trim();
				long a = line.isEmpty() ? -1 : Long.parseLong(line, 16) - bias;
				if (a >= virt && a - virt < 0x10000) {
					seeds.add(a);
				}
			}
		}
		// Origin's drivers start with a zero word and a table of their entry points (offsets), ended by
		// a small value (0022h in the graphics drivers, 0100h in the music driver); the game calls
		// them through far pointers it builds from that table.
		int tableEntries = 0;
		if ((getShort(start) & 0xffff) == 0) {
			for (int i = 2; i < 0x100; i += 2) {
				int off = getShort(start.add(i)) & 0xffff;
				if (off < 0x200) {
					break;
				}
				seeds.add(virt + off);
				tableEntries++;
			}
		}
		// Miles Design's AIL 2 drivers (Privateer's music and sound): the first word points to a table of
		// (function number, offset) pairs, ended by FFFFh
		else if (new String(bytes(start.add(2), 12), java.nio.charset.StandardCharsets.ISO_8859_1).startsWith("Copyright")) {
			int table = getShort(start) & 0xffff;
			for (int i = table; i + 4 <= 0x10000; i += 4) {
				if ((getShort(start.add(i)) & 0xffff) == 0xffff) {
					break;
				}
				seeds.add(virt + (getShort(start.add(i + 2)) & 0xffff));
				tableEntries++;
			}
		}
		println("WcRecomp: driver " + name + ": " + tableEntries + " entry points in its table");
		int dataSeg = driverDataSegment(virt, rel);
		if (dataSeg > 0) {
			List<Long> pointers = driverFarPointers(virt, rel, dataSeg);
			seeds.addAll(pointers);
			println("WcRecomp: driver " + name + ": data at " + Integer.toHexString(dataSeg * 16) + ", " + pointers.size() +
				" far pointers to its code there");
		}
		for (Function f : functions) {
			for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				for (long t : switchTargets(ins)) {
					if (!recompiled(linearToAddress(t))) {
						seeds.add(t);
					}
				}
			}
		}
		// Callbacks: "mov word cs:[var],imm16" into a variable that "call/jmp cs:[var]" goes through,
		// found in the decoded code (the 64 KB snapshot also holds whatever followed the driver), until
		// no new ones turn up.
		List<Fragment> fragments = new ArrayList<>();
		Set<Long> callbacks = new HashSet<>();
		for (int round = 0; round < 8 && !seeds.isEmpty(); round++) {
			for (Fragment fr : fragments(seeds)) {
				fragments.add(fr);
				entries.put(fr.entry, fname(fr.entry));
			}
			List<Instruction> decoded = new ArrayList<>();
			for (Function f : functions) {
				currentProgram.getListing().getInstructions(f.getBody(), true).forEach(decoded::add);
			}
			fragments.forEach(fr -> decoded.addAll(fr.body));
			seeds = new ArrayList<>();
			List<Long> found = callbackTargets(decoded, virt);
			found.addAll(registerTableTargets(decoded, virt));
			if (dataSeg > 0) {
				found.addAll(driverTableTargets(decoded, virt, dataSeg));
			}
			for (long t : found) {
				if (callbacks.add(t)) {
					seeds.add(t);
				}
			}
		}
		println("WcRecomp: driver " + name + ": " + callbacks.size() + " callbacks and register-indexed table entries");

		String h = "drv_" + name + ".h";
		StringBuilder sb = new StringBuilder("#include \"wc_rt.h\"\n#include \"" + h + "\"\n\n");
		TreeMap<Long, String> owner = new TreeMap<>();
		for (Function f : functions) {
			List<Instruction> body = new ArrayList<>();
			for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				body.add(ins);
			}
			emitFunction(f.getEntryPoint().getOffset(), fname(f.getEntryPoint().getOffset()), f.getName() + " @ " + f.getEntryPoint(), body, sb, owner);
		}
		for (Fragment fr : fragments) {
			emitFunction(fr.entry, fname(fr.entry), "discovered entry point @ " + fr.body.get(0).getAddress(), fr.body, sb, owner);
		}
		writeIfChanged(out.resolve("drv_" + name + ".c"), biased(sb.toString(), bias));

		StringBuilder hdr = new StringBuilder("/* Generated by WcRecomp.java. */\n#pragma once\n#include <stdint.h>\n\n");
		hdr.append("extern int64_t ").append(relocVar).append(";\n");
		for (String fn : new TreeSet<>(entries.values())) {
			hdr.append("void ").append(fn).append("(uint32_t at);\n");
		}
		writeIfChanged(out.resolve(h), biased(hdr.toString(), bias));

		// tables: code addresses, the instruction byte ranges and the image, for wc_drivers.c
		StringBuilder t = new StringBuilder("/* Generated by WcRecomp.java: driver " + name + ". */\n");
		t.append("#include \"wc_rt.h\"\n#include \"").append(h).append("\"\n\n");
		t.append("static const uint32_t addr[] = {\n");
		for (long a : owner.keySet()) t.append("0x").append(Long.toHexString(a)).append(",\n");
		t.append("};\nstatic void (*const func[])(uint32_t) = {\n");
		for (String fn : owner.values()) t.append(fn).append(",\n");
		t.append("};\nstatic const uint16_t ranges[][2] = {\n");
		List<long[]> merged = new ArrayList<>();
		for (var e : codeBytes.entrySet()) {
			long off = e.getKey() - virt, len = e.getValue();
			long[] last = merged.isEmpty() ? null : merged.get(merged.size() - 1);
			if (last != null && last[0] + last[1] >= off) {
				last[1] = Math.max(last[1], off + len - last[0]);
			}
			else {
				merged.add(new long[] { off, len });
			}
		}
		for (long[] r : merged) {
			t.append("{ 0x").append(Long.toHexString(r[0])).append(", 0x").append(Long.toHexString(r[1])).append(" },\n");
		}
		List<long[]> tables = new ArrayList<>(); // the same table is also found as [bx+2], [bx+4], ...
		for (var e : driverTables.entrySet()) {
			long off = e.getKey() - virt, len = e.getValue();
			long[] last = tables.isEmpty() ? null : tables.get(tables.size() - 1);
			if (last != null && last[0] + last[1] >= off) {
				last[1] = Math.max(last[1], off + len - last[0]);
			}
			else {
				tables.add(new long[] { off, len });
			}
		}
		t.append("};\nstatic const uint16_t tables[][2] = {\n");
		for (long[] r : tables) {
			t.append("{ 0x").append(Long.toHexString(r[0])).append(", 0x").append(Long.toHexString(r[1])).append(" },\n");
		}
		if (tables.isEmpty()) t.append("{ 0, 0 },\n");
		byte[] image = new byte[0x10000];
		currentProgram.getMemory().getBytes(start, image);
		t.append("};\nstatic const uint8_t image[0x10000] = {");
		for (int i = 0; i < image.length; i++) {
			t.append(i % 32 == 0 ? "\n" : "").append(image[i] & 0xff).append(',');
		}
		t.append("\n};\nstatic const uint16_t relocs[] = {");
		for (int r : rel) t.append(" 0x").append(Integer.toHexString(r)).append(",");
		t.append(rel.isEmpty() ? " 0 };\n" : " };\n");
		t.append("int64_t ").append(relocVar).append(";\n");
		t.append("\nconst struct wc_driver wc_drv_").append(name).append(" = {\n\t\"").append(name).append("\", 0x")
				.append(Long.toHexString(virt)).append(", ").append(owner.size()).append(", addr, func, ")
				.append(merged.size()).append(", ranges, image, &").append(relocVar).append(", ").append(rel.size())
				.append(", relocs, ").append(tables.size()).append(", tables,\n};\n");
		writeIfChanged(out.resolve("drv_" + name + "_tables.c"), biased(t.toString(), bias));
		println(String.format("WcRecomp: driver %s: %d functions + %d fragments, %d instructions in %d byte ranges; " +
			"%d unhandled p-code ops", name, functions.size(), fragments.size(), owner.size(), merged.size(), unhandled));
		writeSummary(out.resolve("summary_" + name + ".json"), functions.size(), fragments.size(), owner.size(), Set.of());
		writeInstructions(out.resolve("instructions_" + name + ".txt"), virt, virt + 0x10000, 0);
	}

	/** Unchanged files keep their timestamps, so the C build only recompiles what changed. */
	private static void writeIfChanged(Path file, String content) throws Exception {
		if (!Files.exists(file) || !Files.readString(file).equals(content)) {
			Files.writeString(file, content);
		}
	}

	private record Fragment(long entry, List<Instruction> body) {}

	/**
	 * Code reached only through pointers in data (stub entries, the entries file) is decoded with the
	 * pseudo-disassembler, which leaves Ghidra's listing alone: there, such code is often missing or
	 * decoded misaligned (e.g. the assembly overlay manager mixes code and data). Each entry point
	 * becomes a fragment holding the instructions its control flow reaches, up to code that is
	 * already recompiled; the functions it calls become fragments too.
	 */
	private List<Fragment> fragments(List<Long> seeds) throws Exception {
		List<Address> pending = new ArrayList<>();
		for (long seed : seeds) {
			pending.add(linearToAddress(seed));
		}
		PseudoDisassembler pdis = new PseudoDisassembler(currentProgram);
		Set<Long> done = new HashSet<>();
		List<Fragment> result = new ArrayList<>();
		while (!pending.isEmpty()) {
			Address a = pending.remove(pending.size() - 1);
			long entry = a.getOffset();
			if (entries.containsKey(entry) || !done.add(entry) || recompiled(a) || driverSeg < 0 && !emitted(entry)) {
				continue;
			}
			TreeMap<Long, Instruction> body = new TreeMap<>();
			List<Address> work = new ArrayList<>(List.of(a));
			while (!work.isEmpty() && body.size() < 20000) {
				Address x = work.remove(work.size() - 1);
				if (body.containsKey(x.getOffset()) || x.getOffset() != entry && recompiled(x) ||
						driverSeg < 0 && !emitted(x.getOffset())) {
					continue;
				}
				Instruction pi;
				try {
					pi = pdis.disassemble(x);
				}
				catch (Exception e) {
					pi = null;
				}
				if (pi == null) {
					continue;
				}
				body.put(x.getOffset(), pi);
				for (Address t : pi.getFlows()) {
					long real = nearTarget(pi, t);
					(pi.getFlowType().isCall() ? pending : work).add(real == t.getOffset() ? t : linearToAddress(real));
				}
				if (pi.getFallThrough() != null) {
					work.add(pi.getFallThrough());
				}
				for (long t : switchTargets(pi)) {
					work.add(linearToAddress(t));
				}
			}
			if (body.isEmpty()) {
				println("WcRecomp: cannot decode an instruction at " + a);
				continue;
			}
			result.add(new Fragment(entry, new ArrayList<>(body.values())));
		}
		println("WcRecomp: decoded " + result.size() + " fragments from " + seeds.size() + " entry points, " +
			fragmentSwitches + " switch tables in them");
		return result;
	}

	/**
	 * The cases of a Borland switch in code Ghidra didn't analyze (WcSwitches only sees its functions):
	 * "cmp bx,N; ja default; shl bx,1; jmp cs:[bx+table]", the table in the code segment. In the
	 * (hand-written) drivers also unbounded "jmp cs:[bx/si/di+table]": as many words as look like code
	 * offsets (their tables end in zeros).
	 */
	private List<Long> switchTargets(Instruction ins) {
		List<Long> targets = new ArrayList<>();
		try {
			byte[] b = ins.getBytes();
			List<Long> sparse = sparseSwitchTargets(ins, b);
			if (!sparse.isEmpty()) {
				fragmentSwitches++;
				return sparse;
			}
			int modrm = b.length == 5 ? b[2] & 0xff : 0;
			if (b.length != 5 || (b[0] & 0xff) != 0x2e || (b[1] & 0xff) != 0xff ||
					!(modrm == 0xa7 || driverSeg >= 0 && (modrm == 0xa4 || modrm == 0xa5))) {
				return targets;
			}
			long at = ins.getAddress().getOffset();
			int table = (b[3] & 0xff) | (b[4] & 0xff) << 8;
			byte[] p = new byte[8];
			currentProgram.getMemory().getBytes(linearToAddress(at - 8), p);
			int n;
			if ((p[1] & 0xff) == 0x83 && (p[2] & 0xff) == 0xfb && (p[4] & 0xff) == 0x77 && (p[6] & 0xff) == 0xd1 && (p[7] & 0xff) == 0xe3) {
				n = p[3] & 0xff;
			}
			else if ((p[0] & 0xff) == 0x81 && (p[1] & 0xff) == 0xfb && (p[4] & 0xff) == 0x77 && (p[6] & 0xff) == 0xd1 && (p[7] & 0xff) == 0xe3) {
				n = (p[2] & 0xff) | (p[3] & 0xff) << 8;
			}
			else if ((p[1] & 0xff) == 0x76 && (p[2] & 0xff) == 3 && (p[3] & 0xff) == 0xe9 && (p[6] & 0xff) == 0xd1 && (p[7] & 0xff) == 0xe3) {
				// the default too far for JA: cmp bx,n; jbe +3; jmp default; shl bx,1
				byte[] c = new byte[4];
				currentProgram.getMemory().getBytes(linearToAddress(at - 11), c);
				if ((c[1] & 0xff) == 0x83 && (c[2] & 0xff) == 0xfb) {
					n = c[3] & 0xff;
				}
				else if ((c[0] & 0xff) == 0x81 && (c[1] & 0xff) == 0xfb) {
					n = (c[2] & 0xff) | (p[0] & 0xff) << 8;
				}
				else {
					return targets;
				}
			}
			else if ((n = mscCaseCount(at)) >= 0) {
				// Microsoft C (X-Wing)
			}
			else if (driverSeg >= 0) {
				n = -1;
			}
			else {
				return targets;
			}
			long cs = driverSeg >= 0 ? driverSeg * 16L : realSegment(ins) * 16L;
			for (int i = 0; (n < 0 || i <= n) && i < 256; i++) {
				int off = getShort(linearToAddress(cs + table + 2 * i)) & 0xffff;
				if (n < 0 && (off < 0x200 || off >= 0xc000)) {
					break;
				}
				targets.add(cs + off);
			}
			fragmentSwitches++;
		}
		catch (Exception e) {
			// not readable: no cases
		}
		return targets;
	}

	/**
	 * Microsoft C's dense switch: "cmp ax,N; jbe +3; jmp default; shl ax,1; xchg ax,bx; jmp cs:[bx+table]"
	 * (or "ja default" for a near default; cmp ax with an imm16 or a sign-extended imm8). N, or -1.
	 */
	private int mscCaseCount(long jmp) throws Exception {
		byte[] p = new byte[13];
		currentProgram.getMemory().getBytes(linearToAddress(jmp - p.length), p);
		int e = p.length; // p[e-3..e-1] = d1 e0 93
		if ((p[e - 1] & 0xff) != 0x93 || (p[e - 3] & 0xff) != 0xd1 || (p[e - 2] & 0xff) != 0xe0) {
			return -1;
		}
		int c; // where the jump after the cmp ends
		if ((p[e - 8] & 0xff) == 0x76 && (p[e - 7] & 0xff) == 3 && (p[e - 6] & 0xff) == 0xe9) {
			c = e - 8;
		}
		else if ((p[e - 5] & 0xff) == 0x77) {
			c = e - 5;
		}
		else {
			return -1;
		}
		if ((p[c - 3] & 0xff) == 0x3d) {
			return (p[c - 2] & 0xff) | (p[c - 1] & 0xff) << 8;
		}
		if ((p[c - 3] & 0xff) == 0x83 && (p[c - 2] & 0xff) == 0xf8) {
			return p[c - 1] & 0xff;
		}
		return -1;
	}

	/**
	 * Tables reached as "add/mov reg,table; call/jmp cs:[reg]" (reg = SI, DI, BX): the words from the
	 * table up to the next decoded instruction (in the drivers the code continues right after it).
	 */
	private List<Long> registerTableTargets(List<Instruction> code, long base) throws Exception {
		Set<Long> starts = new HashSet<>();
		for (Instruction ins : code) {
			starts.add(ins.getAddress().getOffset());
		}
		List<Long> targets = new ArrayList<>();
		for (Instruction ins : code) {
			byte[] b = ins.getBytes();
			int m = b.length == 3 ? b[2] & 0xff : 0;
			if (b.length != 3 || (b[0] & 0xff) != 0x2e || (b[1] & 0xff) != 0xff ||
					!(m == 0x14 || m == 0x15 || m == 0x17 || m == 0x24 || m == 0x25 || m == 0x27)) {
				continue;
			}
			int reg = m & 7; // 4 SI, 5 DI, 7 BX
			int addOp = reg == 4 ? 0xc6 : reg == 5 ? 0xc7 : 0xc3, movOp = reg == 4 ? 0xbe : reg == 5 ? 0xbf : 0xbb;
			long at = ins.getAddress().getOffset();
			byte[] p = new byte[4];
			currentProgram.getMemory().getBytes(linearToAddress(at - 4), p);
			int table;
			if ((p[0] & 0xff) == 0x81 && (p[1] & 0xff) == addOp) {
				table = (p[2] & 0xff) | (p[3] & 0xff) << 8;
			}
			else if ((p[1] & 0xff) == movOp) {
				table = (p[2] & 0xff) | (p[3] & 0xff) << 8;
			}
			else {
				continue;
			}
			for (int i = 0; i < 16 && !starts.contains(base + table + 2 * i); i++) {
				int off = getShort(linearToAddress(base + table + 2 * i)) & 0xffff;
				if (off < 0x200 || off >= 0xc000) {
					break;
				}
				targets.add(base + off);
			}
		}
		return targets;
	}

	/**
	 * The program's near calls through variables: "mov word [var],imm16" and "call/jmp word [var]" in
	 * the same code segment (any segment prefix; Privateer picks its sprite decoder so, "call ss:[4938]"),
	 * so the constants are offsets in that segment.
	 */
	private List<Long> storedCallTargets(List<Instruction> code) {
		Map<String, Set<Integer>> stores = new HashMap<>();
		Set<String> calls = new HashSet<>();
		for (Instruction ins : code) {
			try {
				byte[] b = ins.getBytes();
				int i = 0, pre = 0x3e;
				if (b.length > 0 && ((b[0] & 0xff) == 0x26 || (b[0] & 0xff) == 0x2e || (b[0] & 0xff) == 0x36 || (b[0] & 0xff) == 0x3e)) {
					pre = b[0] & 0xff;
					i = 1;
				}
				if (b.length < i + 4) {
					continue;
				}
				int disp = (b[i + 2] & 0xff) | (b[i + 3] & 0xff) << 8;
				String key = realSegment(ins) + ":" + pre + ":" + disp;
				if (b.length == i + 4 && (b[i] & 0xff) == 0xff && ((b[i + 1] & 0xff) == 0x16 || (b[i + 1] & 0xff) == 0x26)) {
					calls.add(key);
				}
				if (b.length == i + 6 && (b[i] & 0xff) == 0xc7 && (b[i + 1] & 0xff) == 0x06) {
					stores.computeIfAbsent(key, k -> new HashSet<>()).add((b[i + 4] & 0xff) | (b[i + 5] & 0xff) << 8);
				}
			}
			catch (Exception e) {
				// no bytes
			}
		}
		// "mov reg,imm16 ... mov word [var],reg" with the constant up to 5 instructions before, all of them
		// (Privateer: "mov ax,06e5; cmp bl,bh; jb; mov ax,0a47; mov ss:[493a],ax", later "jmp ss:[493a]")
		List<Instruction> sorted = new ArrayList<>(code);
		sorted.sort((x, y) -> x.getAddress().compareTo(y.getAddress()));
		for (int k = 0; k < sorted.size(); k++) {
			try {
				Instruction ins = sorted.get(k);
				byte[] b = ins.getBytes();
				int i = 0, pre = 0x3e;
				if (b.length > 0 && ((b[0] & 0xff) == 0x26 || (b[0] & 0xff) == 0x2e || (b[0] & 0xff) == 0x36 || (b[0] & 0xff) == 0x3e)) {
					pre = b[0] & 0xff;
					i = 1;
				}
				int reg, disp;
				if (b.length == i + 3 && (b[i] & 0xff) == 0xa3) {
					reg = 0;
					disp = (b[i + 1] & 0xff) | (b[i + 2] & 0xff) << 8;
				}
				else if (b.length == i + 4 && (b[i] & 0xff) == 0x89 && (b[i + 1] & 0xc7) == 0x06) {
					reg = (b[i + 1] >> 3) & 7;
					disp = (b[i + 2] & 0xff) | (b[i + 3] & 0xff) << 8;
				}
				else {
					continue;
				}
				String key = realSegment(ins) + ":" + pre + ":" + disp;
				for (int j = k - 1; j >= Math.max(0, k - 5); j--) {
					Instruction pj = sorted.get(j);
					if (pj.getAddress().getOffset() < ins.getAddress().getOffset() - 24) {
						break;
					}
					byte[] a = pj.getBytes();
					if (a.length == 3 && (a[0] & 0xff) == (0xb8 | reg)) {
						stores.computeIfAbsent(key, x -> new HashSet<>()).add((a[1] & 0xff) | (a[2] & 0xff) << 8);
					}
				}
			}
			catch (Exception e) {
				// no bytes
			}
		}
		List<Long> targets = new ArrayList<>();
		// "add reg,imm16 ... call word ss:[reg]" (reg DI, SI or BX; Privateer's sprite code, by a mode
		// variable): a table of offsets in the data segment; read it while they are in the code segment
		for (int k = 0; k < sorted.size() && dgroup >= 0; k++) {
			try {
				byte[] b = sorted.get(k).getBytes();
				int i = b.length > 0 && ((b[0] & 0xff) == 0x36 || (b[0] & 0xff) == 0x3e) ? 1 : 0;
				int rm = b.length == i + 2 && (b[i] & 0xff) == 0xff ? b[i + 1] & 0xff : -1;
				int reg = rm == 0x15 ? 7 : rm == 0x14 ? 6 : rm == 0x17 ? 3 : -1;
				if (reg < 0) {
					continue;
				}
				for (int j = k - 1; j >= Math.max(0, k - 3); j--) {
					byte[] a = sorted.get(j).getBytes();
					if (a.length == 4 && (a[0] & 0xff) == 0x81 && (a[1] & 0xff) == (0xc0 | reg)) {
						int table = (a[2] & 0xff) | (a[3] & 0xff) << 8;
						long seg = realSegment(sorted.get(k));
						Segment s = segmentOf(seg * 16);
						for (int n = 0; n < 64; n++) {
							int off = getShort(linearToAddress(dgroup * 16L + table + 2 * n)) & 0xffff;
							if (s == null || seg * 16 + off >= s.end || off < 0x10) {
								break;
							}
							targets.add(seg * 16 + off);
						}
						break;
					}
				}
			}
			catch (Exception e) {
				// no bytes
			}
		}
		for (var e : stores.entrySet()) {
			if (!calls.contains(e.getKey())) {
				continue;
			}
			long seg = Long.parseLong(e.getKey().substring(0, e.getKey().indexOf(':')));
			for (int off : e.getValue()) {
				Segment s = segmentOf(seg * 16 + off);
				if (s != null && s.seg == seg) {
					targets.add(seg * 16 + off);
				}
			}
		}
		return targets;
	}

	/**
	 * (X-Wing) Far pointers to code: a relocated segment word naming a segment of this program, and the word
	 * before it as the offset (a far pointer in data, or a far call's operand), where an instruction starts or
	 * none is decoded yet, and the bytes decode as ordinary code. The resident program's data holds such
	 * pointers into the sections (callbacks, tables) that only show at runtime otherwise; naming one of the
	 * section's own segments tells which of the sections at that address they mean.
	 */
	private List<Long> farPointerTargets() throws Exception {
		Set<Long> segs = new HashSet<>();
		for (Segment g : segments) {
			if (emitted(g.start)) segs.add((long) g.seg);
		}
		PseudoDisassembler pdis = new PseudoDisassembler(currentProgram);
		List<Long> targets = new ArrayList<>();
		for (var e : relocs.entrySet()) {
			long seg = e.getValue();
			if (!segs.contains(seg)) {
				continue;
			}
			Address offAt = linearToAddress(e.getKey() - 2);
			if (!currentProgram.getMemory().contains(offAt)) {
				continue;
			}
			long t = seg * 16 + (getShort(offAt) & 0xffff);
			Address ta = linearToAddress(t);
			if (!emitted(t) || !currentProgram.getMemory().contains(ta) || recompiled(ta)) {
				continue;
			}
			Instruction at = getInstructionContaining(ta);
			if (at != null && !at.getAddress().equals(ta)) {
				continue; // inside an instruction
			}
			if (codeRun(pdis, t - IMAGE_BASE, Integer.MAX_VALUE) < 0) {
				continue;
			}
			targets.add(t);
		}
		// The offset and the segment as immediates of neighbouring instructions: "mov bx,117eh; mov si,seg"
		// (either order, any 16-bit registers) or "push seg; push off", then passed as a callback (section 4
		// passes one 12 times, 30117e). Most such pairs in the sections point to strings and tables in
		// segments of their code area, so only a routine's start counts here.
		int pairs = 0;
		for (var e : relocs.entrySet()) {
			long seg = e.getValue(), at = e.getKey();
			if (!segs.contains(seg)) {
				continue;
			}
			int op = byteAt(at - 1);
			List<Integer> offs = new ArrayList<>();
			if (op >= 0xb8 && op <= 0xbf) {
				int before = byteAt(at - 4), after = byteAt(at + 2);
				if (before >= 0xb8 && before <= 0xbf) offs.add(wordAt(at - 3));
				if (after >= 0xb8 && after <= 0xbf) offs.add(wordAt(at + 3));
			}
			else if (op == 0x68) {
				if (byteAt(at + 2) == 0x68) offs.add(wordAt(at + 3));
			}
			for (int off : offs) {
				long t = seg * 16 + off;
				if (off < 0 || targets.contains(t) || !emitted(t) || !currentProgram.getMemory().contains(linearToAddress(t)) ||
						recompiled(linearToAddress(t)) || !routineStart(t)) {
					continue;
				}
				int b = byteAt(t);
				if (b != 0xc3 && b != 0xcb && codeRun(pdis, t - IMAGE_BASE, Integer.MAX_VALUE) < 0) {
					continue;
				}
				targets.add(t);
				pairs++;
			}
		}
		println("WcRecomp: " + pairs + " far pointers built from two immediates");
		return targets;
	}

	private int byteAt(long lin) {
		try {
			return getByte(linearToAddress(lin)) & 0xff;
		}
		catch (Exception e) {
			return -1;
		}
	}

	private int wordAt(long lin) {
		int lo = byteAt(lin), hi = byteAt(lin + 1);
		return lo < 0 || hi < 0 ? -1 : lo | hi << 8;
	}

	/**
	 * Whether a routine starts at lin: a frame (push bp; mov bp,sp, or enter n,0), or the code right after a
	 * return (RET/RETF, perhaps a NOP of padding between): frameless routines and bare "retf" callbacks.
	 * Never inside a decoded instruction; a decoded instruction before it must be that return.
	 */
	private boolean routineStart(long lin) {
		Instruction in = getInstructionContaining(linearToAddress(lin));
		if (in != null && in.getAddress().getOffset() != lin) {
			return false;
		}
		int b0 = byteAt(lin), b1 = byteAt(lin + 1), b2 = byteAt(lin + 2), b3 = byteAt(lin + 3);
		if ((b0 == 0x55 && b1 == 0x8b && b2 == 0xec) || (b0 == 0xc8 && b3 == 0)) {
			return true;
		}
		long r = byteAt(lin - 1) == 0x90 ? lin - 2 : lin - 1;
		Instruction prev = getInstructionContaining(linearToAddress(r));
		if (prev != null) {
			String m = prev.getMnemonicString();
			return prev.getAddress().getOffset() + prev.getLength() == r + 1 && (m.equals("RET") || m.equals("RETF"));
		}
		return byteAt(r) == 0xc3 || byteAt(r) == 0xcb;
	}

	/**
	 * (X-Wing's iMUSE) The data segment of a module DOS loaded: the relocated word of "mov r16,seg;
	 * mov ds,r16". -1 if there is none, or more than one.
	 */
	private int driverDataSegment(long virt, List<Integer> rel) {
		Set<Integer> ds = new HashSet<>();
		for (int o : rel) {
			int op = byteAt(virt + o - 1);
			if (op >= 0xb8 && op <= 0xbf && byteAt(virt + o + 2) == 0x8e && byteAt(virt + o + 3) == (0xd8 | (op - 0xb8))) {
				ds.add(wordAt(virt + o));
			}
		}
		return ds.size() == 1 ? ds.iterator().next() : -1;
	}

	private static final Pattern DS_TABLE = Pattern.compile(
		"^(MOV [A-Z]{2},word ptr|CALL word ptr|JMP word ptr|PUSH word ptr) \\[(BX|SI|DI)( \\+ (SI|DI))?( \\+ 0x([0-9a-f]+))?\\]$");

	/**
	 * (X-Wing's iMUSE) Tables of near code pointers in a driver's data: where a DS operand [reg + disp] of
	 * MOV/CALL/JMP/PUSH points (each driver's entry dispatches through "mov ax,[bx+0]"; IMUSE.ENG has command
	 * tables), the words from there that are routines' starts in the code before the data (zeros skipped),
	 * when at least two are.
	 */
	private List<Long> driverTableTargets(List<Instruction> code, long virt, int ds) {
		List<Long> targets = new ArrayList<>();
		Set<Long> tables = new HashSet<>();
		for (Instruction ins : code) {
			Matcher m = DS_TABLE.matcher(ins.toString());
			if (!m.matches()) {
				continue;
			}
			long table = virt + ds * 16L + (m.group(6) == null ? 0 : Long.parseLong(m.group(6), 16));
			if (!tables.add(table)) {
				continue;
			}
			List<Long> found = new ArrayList<>();
			int end = 0;
			for (int i = 0, zeros = 0; i < 64 && zeros < 3; i++) {
				int w = wordAt(table + 2 * i);
				if (w == 0) {
					zeros++;
					continue;
				}
				zeros = 0;
				if (w < 0x10 || w >= ds * 16 || !routineStart(virt + w)) {
					break;
				}
				found.add(virt + w);
				end = 2 * (i + 1);
			}
			if (found.size() >= 2) {
				targets.addAll(found);
				driverTables.merge(table, end, Math::max);
			}
		}
		return targets;
	}

	/** (X-Wing's wave drivers) Far pointers to code in a driver's data: a relocated 0 (the code segment). */
	private List<Long> driverFarPointers(long virt, List<Integer> rel, int ds) {
		List<Long> targets = new ArrayList<>();
		for (int o : rel) {
			if (o >= ds * 16 && wordAt(virt + o) == 0) {
				int off = wordAt(virt + o - 2);
				if (off >= 0x10 && off < ds * 16 && routineStart(virt + off)) {
					targets.add(virt + off);
				}
			}
		}
		return targets;
	}

	/**
	 * Whether the bytes from image offset p decode as ordinary code: at least 3 instructions (at most 200)
	 * up to a return or jump, none of them data's (NOT_CODE, x87, control/debug registers, a zero word: zeros
	 * decode as "add [bx+si],al", and a pointer into a zeroed area made 64 KB fragments of them), all before
	 * limit. Returns the length decoded, or -1.
	 */
	private int codeRun(PseudoDisassembler pdis, long p, long limit) {
		long x = p;
		for (int count = 1; count <= 200 && x < limit; count++) {
			Instruction pi;
			try {
				pi = pdis.disassemble(linearToAddress(IMAGE_BASE + x));
			}
			catch (Exception e) {
				pi = null;
			}
			if (pi == null || x + pi.getLength() > limit) {
				return -1;
			}
			String m = pi.getMnemonicString(), text = pi.toString();
			if (NOT_CODE.contains(m) || m.startsWith("F") || text.matches(".*\\b[CD]R[0-7]\\b.*")) {
				return -1;
			}
			try {
				byte[] b = pi.getBytes();
				if (b.length >= 2 && b[0] == 0 && b[1] == 0) {
					return -1;
				}
			}
			catch (Exception e) {
				return -1;
			}
			x += pi.getLength();
			if (m.equals("RET") || m.equals("RETF") || m.equals("IRET") || m.equals("JMP") || m.equals("JMPF")) {
				return count >= 3 ? (int) (x - p) : -1;
			}
		}
		return -1;
	}

	/** Mnemonics that ordinary code doesn't have: in a sweep, data decoded as code (see sweepTargets). */
	private static final Set<String> NOT_CODE = Set.of("HLT", "INT3", "INTO", "ARPL", "BOUND", "LGDT", "SGDT", "LIDT",
		"SIDT", "LLDT", "SLDT", "LTR", "STR", "LMSW", "SMSW", "CLTS", "INVD", "WBINVD", "RDMSR", "WRMSR", "CPUID", "RDTSC",
		"FEMMS", "EMMS", "UD2", "AAA", "AAS", "DAA", "DAS", "AAM", "AAD", "SALC", "XLAT", "WAIT", "INSB", "INSW", "OUTSB",
		"OUTSW", "CMC", "SAHF", "LAHF", "PUSHAD", "POPAD", "IRETD", "VERR", "VERW", "LAR", "LSL");

	/**
	 * Code no analysis reaches (a game option, `sweep` in cli.ts' GAMES: Privateer, where such code came up
	 * one restart at a time in play): every stretch of the code segments that no decoded instruction
	 * covers, decoded from its start, is an entry point when it is at least 3 ordinary instructions up to
	 * a return or jump inside the stretch. Data decodes as junk sooner or later (the x87, system and BCD
	 * instructions above, an invalid opcode), so little of it passes; what does is never run.
	 */
	private List<Long> sweepTargets(List<Fragment> fragments) throws Exception {
		java.util.BitSet covered = new java.util.BitSet();
		for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
			long a = ins.getAddress().getOffset() - IMAGE_BASE;
			if (a >= 0) covered.set((int) a, (int) a + ins.getLength());
		}
		for (Fragment fr : fragments) {
			for (Instruction ins : fr.body) {
				long a = ins.getAddress().getOffset() - IMAGE_BASE;
				if (a >= 0) covered.set((int) a, (int) a + ins.getLength());
			}
		}
		PseudoDisassembler pdis = new PseudoDisassembler(currentProgram);
		List<Long> targets = new ArrayList<>();
		for (Segment s : segments) {
			if (s.name.startsWith("stub") || !emitted(s.start)) {
				continue; // (X-Wing) another program's: the resident code or an ancestor section in a section's
			}
			int p = (int) (s.start - IMAGE_BASE), end = (int) (s.end - IMAGE_BASE);
			while (p < end) {
				p = covered.nextClearBit(p);
				if (p >= end) {
					break;
				}
				int q = Math.min(covered.nextSetBit(p) < 0 ? end : covered.nextSetBit(p), end);
				boolean ok = q - p >= 4 && codeRun(pdis, p, q) >= 0;
				if (ok) {
					targets.add(IMAGE_BASE + p);
				}
				p = q;
			}
		}
		return targets;
	}

	/** Constants stored with "mov word cs:[var],imm16" into variables that "call/jmp cs:[var]" uses. */
	private static List<Long> callbackTargets(List<Instruction> code, long base) {
		Set<Integer> vars = new HashSet<>();
		List<int[]> stores = new ArrayList<>();
		for (Instruction ins : code) {
			try {
				byte[] b = ins.getBytes();
				if (b.length == 5 && (b[0] & 0xff) == 0x2e && (b[1] & 0xff) == 0xff &&
						((b[2] & 0xff) == 0x16 || (b[2] & 0xff) == 0x26)) {
					vars.add((b[3] & 0xff) | (b[4] & 0xff) << 8);
				}
				if (b.length == 7 && (b[0] & 0xff) == 0x2e && (b[1] & 0xff) == 0xc7 && (b[2] & 0xff) == 0x06) {
					stores.add(new int[] { (b[3] & 0xff) | (b[4] & 0xff) << 8, (b[5] & 0xff) | (b[6] & 0xff) << 8 });
				}
			}
			catch (Exception e) {
				// no bytes
			}
		}
		// "mov reg,imm16" shortly before "mov cs:[var],reg" (AX: 2e a3 var; others: 2e 89 modrm var)
		List<Instruction> sorted = new ArrayList<>(code);
		sorted.sort((x, y) -> x.getAddress().compareTo(y.getAddress()));
		for (int k = 0; k < sorted.size(); k++) {
			try {
				byte[] b = sorted.get(k).getBytes();
				int reg, var;
				if (b.length == 4 && (b[0] & 0xff) == 0x2e && (b[1] & 0xff) == 0xa3) {
					reg = 0;
					var = (b[2] & 0xff) | (b[3] & 0xff) << 8;
				}
				else if (b.length == 5 && (b[0] & 0xff) == 0x2e && (b[1] & 0xff) == 0x89 && ((b[2] & 0xff) & 0xc7) == 0x06) {
					reg = ((b[2] & 0xff) >> 3) & 7;
					var = (b[3] & 0xff) | (b[4] & 0xff) << 8;
				}
				else {
					continue;
				}
				for (int j = Math.max(0, k - 4); j < k; j++) {
					byte[] m = sorted.get(j).getBytes();
					if (m.length == 3 && (m[0] & 0xff) == 0xb8 + reg) {
						stores.add(new int[] { var, (m[1] & 0xff) | (m[2] & 0xff) << 8 });
					}
				}
			}
			catch (Exception e) {
				// no bytes
			}
		}
		List<Long> targets = new ArrayList<>();
		for (int[] st : stores) {
			if (vars.contains(st[0]) && st[1] >= 0x200) {
				targets.add(base + st[1]);
			}
		}
		return targets;
	}

	/**
	 * Borland's switch for scattered case values: "mov cx,N; mov bx,table; L: mov ax,cs:[bx];
	 * cmp ax,value (or directly cmp cs:[bx],ax); jz found; inc bx; inc bx; loop L; jmp default; found: jmp cs:[bx+2N]" with N
	 * values and then N targets in the code segment. A switch on a long compares N low words, then
	 * N high words (cs:[bx+2N]), and jumps through cs:[bx+4N].
	 */
	private List<Long> sparseSwitchTargets(Instruction ins, byte[] b) throws Exception {
		List<Long> targets = new ArrayList<>();
		int disp;
		if (b.length == 4 && (b[0] & 0xff) == 0x2e && (b[1] & 0xff) == 0xff && (b[2] & 0xff) == 0x67) {
			disp = b[3] & 0xff;
		}
		else if (b.length == 5 && (b[0] & 0xff) == 0x2e && (b[1] & 0xff) == 0xff && (b[2] & 0xff) == 0xa7) {
			disp = (b[3] & 0xff) | (b[4] & 0xff) << 8;
		}
		else {
			return targets;
		}
		long at = ins.getAddress().getOffset();
		byte[] p = new byte[40];
		currentProgram.getMemory().getBytes(linearToAddress(at - p.length), p);
		for (int i = p.length - 10; i >= 0; i--) {
			// Borland C++ 3's switch on a long with 386 code (Privateer): "66 2e 8b 07" (mov eax,cs:[bx]),
			// N dword values, bx += 4; found: "add cx,cx; add bx,cx; jmp cs:[bx+2N]", the targets after the values
			boolean dword = (p[i + 6] & 0xff) == 0x66;
			int j = dword ? i + 1 : i;
			int op = p[j + 7] & 0xff; // mov ax,cs:[bx] / cmp cs:[bx],ax / cmp ax,cs:[bx]
			if ((p[i] & 0xff) == 0xb9 && (p[i + 3] & 0xff) == 0xbb && (p[j + 6] & 0xff) == 0x2e &&
					(op == 0x8b || op == 0x39 || op == 0x3b) && (p[j + 8] & 0xff) == 0x07) {
				int n = (p[i + 1] & 0xff) | (p[i + 2] & 0xff) << 8;
				int table = (p[i + 4] & 0xff) | (p[i + 5] & 0xff) << 8;
				if ((dword ? disp != 2 * n : disp != 2 * n && disp != 4 * n) || n > 256) {
					return targets;
				}
				int first = dword ? 4 * n : disp;
				long cs = driverSeg >= 0 ? driverSeg * 16L : realSegment(ins) * 16L;
				for (int k = 0; k < n; k++) {
					targets.add(cs + (getShort(linearToAddress(cs + table + first + 2 * k)) & 0xffff));
				}
				return targets;
			}
		}
		return targets;
	}

	/**
	 * A driver's C with its code addresses moved up by bias: the 5-digit hex addresses in its 64 KB
	 * (0x..., F_..., L_..., P_...). Constants are emitted with a ULL suffix and stay as they are.
	 */
	private String biased(String c, long bias) {
		if (bias == 0) {
			return c;
		}
		long seg = driverSeg * 16L >> 16;
		Matcher m = Pattern.compile("\\b(0x|F_|L_|P_)(" + Long.toHexString(seg) + "[0-9a-f]{4})\\b").matcher(c);
		StringBuilder sb = new StringBuilder();
		while (m.find()) {
			m.appendReplacement(sb, m.group(1) + Long.toHexString(Long.parseLong(m.group(2), 16) + bias));
		}
		m.appendTail(sb);
		return sb.toString();
	}

	private byte[] bytes(Address a, int n) throws Exception {
		byte[] b = new byte[n];
		currentProgram.getMemory().getBytes(a, b);
		return b;
	}

	/** An instruction start inside a Ghidra function, i.e. code that is emitted anyway. */
	private boolean recompiled(Address a) {
		// (X-Wing) by a function this program emits: an ancestor section's function, as Ghidra decoded it,
		// can run on into a section's code (section 5's epilogue at 34171e, a jump target its own function
		// never reached), and the seed was dropped as recompiled
		Function f = getFunctionContaining(a);
		return getInstructionAt(a) != null && f != null && emitted(f.getEntryPoint().getOffset());
	}

	private StringBuilder fileFor(long entry, Map<String, StringBuilder> files) {
		Segment seg = segmentOf(entry);
		String file = "seg_" + (seg != null ? seg.name : "unknown") + ".c";
		return files.computeIfAbsent(file, k -> new StringBuilder());
	}

	/** A linear address as seg:off in the segment the manifest puts it in. */
	private Address linearToAddress(long linear) {
		Segment s = segmentOf(linear);
		int seg = driverSeg >= 0 ? driverSeg : s != null ? s.seg : (int) (linear >> 4);
		SegmentedAddressSpace space = (SegmentedAddressSpace) currentProgram.getAddressFactory().getDefaultAddressSpace();
		return space.getAddress(seg, (int) (linear - seg * 16L));
	}

	// ---- per function ----

	/** The shadow stack's entry for a call, with the runtime return address as the call pushed it (CS:IP on
	 * the stack for a far call, IP and the current CS for a near one): returns compare with it first. */
	private String pushRet(Instruction ins, long at) {
		String code = "0x" + Long.toHexString(at + ins.getLength());
		String ip = "mrd(lin(rd(0x104, 2), rd(0x10, 2)), 2)";
		String cs = ins.getMnemonicString().equals("CALLF") ? "mrd(lin(rd(0x104, 2), rd(0x10, 2) + 2), 2)" : "rd(0x102, 2)";
		return "push_ret_at(" + code + ", (uint32_t)lin(" + cs + ", " + ip + ")); ";
	}

	/** The call's return offset: its runtime address (the image at the load segment) less CS. */
	private String realReturnOffset() {
		// a far call has set CS to the target's already (Ghidra's p-code: push CS, CS = target, push the offset):
		// the caller's is the word on the stack
		String cs = callFar ? "mrd(lin(rd(0x104, 2), rd(0x10, 2)), 2)" : "rd(0x102, 2)";
		return "((0x" + Long.toHexString(callNextReal) + "ULL + (wc_reloc + 0x1000) * 16 - " + cs + " * 16) & 0xffff) /* real return offset */";
	}

	/** (X-Wing) instructions of unrolled runs (address -> position of their 16-bit displacement) */
	private final Map<Long, Integer> runDisp = new HashMap<>();
	/** (X-Wing) the area the unrolled runs are in, which the game rewrites at runtime (-1: none) */
	private long runsLo = -1, runsHi = -1;

	/**
	 * (X-Wing) Unrolled runs that the game modifies: section 22's sprite scaler has nine runs of 160-190
	 * `mov [bx+disp16],al`; it sets each displacement at runtime, then writes a RET (C3h) at the instruction
	 * where a call should end, calls the instruction where it should start (`call dx`, 7a39f3) and puts
	 * the byte back. A run is at least 32 identical instructions of 3-6 bytes ending in a 16-bit
	 * displacement or immediate; its start is an entry point (every instruction of a function is one).
	 */
	private List<Long> unrolledRuns() throws Exception {
		PseudoDisassembler pdis = new PseudoDisassembler(currentProgram);
		List<Long> starts = new ArrayList<>();
		for (Segment s : segments) {
			if (s.name.startsWith("stub") || !emitted(s.start)) {
				continue;
			}
			int n = (int) (s.end - s.start);
			byte[] b = new byte[n];
			try {
				currentProgram.getMemory().getBytes(linearToAddress(s.start), b);
			}
			catch (Exception e) {
				continue;
			}
			for (int a = 0; a < n;) {
				int found = 0, len = 0;
				for (int l = 3; l <= 6 && found == 0; l++) {
					int k = 1;
					while (a + (k + 1) * l <= n && java.util.Arrays.equals(b, a, a + l, b, a + k * l, a + (k + 1) * l)) {
						k++;
					}
					if (k >= 32) {
						found = k;
						len = l;
					}
				}
				if (found == 0) {
					a++;
					continue;
				}
				Instruction pi;
				try {
					pi = pdis.disassemble(linearToAddress(s.start + a));
				}
				catch (Exception e) {
					pi = null;
				}
				if (pi != null && pi.getLength() == len && !NOT_CODE.contains(pi.getMnemonicString()) &&
						!pi.getMnemonicString().startsWith("F")) {
					starts.add(s.start + a);
					runsLo = runsLo < 0 ? s.start + a : Math.min(runsLo, s.start + a);
					runsHi = Math.max(runsHi, s.start + a + (long) found * len + 16); /* and what follows the last */
					for (int k = 0; k < found; k++) {
						runDisp.put(s.start + a + (long) k * len, len - 2);
					}
				}
				a += found * len;
			}
		}
		return starts;
	}

	/** An unrolled run's instruction: a RET if one was written over it, its displacement as it is in memory. */
	private void patchRunInstruction(Instruction ins, StringBuilder code, int start, int pos) {
		long rt = ins.getAddress().getOffset() - IMAGE_BASE;
		String here = "0x" + Long.toHexString(rt) + "ULL + (wc_reloc + 0x1000) * 16";
		int body = code.indexOf("\n", start) + 1;
		String text = code.substring(body);
		int v;
		try {
			byte[] b = ins.getBytes();
			v = (b[pos] & 0xff) | (b[pos + 1] & 0xff) << 8;
		}
		catch (Exception e) {
			return;
		}
		String constant = "0x" + Integer.toHexString(v) + "ULL";
		if (!text.contains(constant)) {
			println("WcRecomp: no constant " + constant + " in the unrolled run's " + ins + " at " + ins.getAddress());
		}
		text = text.replace(constant, "mrd(" + here + " + " + pos + ", 2)");
		String ret = "\tif (mrd(" + here + ", 1) == 0xc3) { /* a RET written over it */ uint16_t ip = (uint16_t)mrd(lin(rd(0x104, 2), " +
			"rd(0x10, 2)), 2); wr(0x10, 2, rd(0x10, 2) + 2); uint32_t pt = (uint32_t)lin(rd(0x102, 2), ip); " +
			"if (!returns_here(pt)) run(pt); return; }\n";
		code.replace(body, code.length(), ret + text);
	}

	/** The entry of the function being emitted (realSegment), -1 outside emitFunction. */
	private long emitEntry = -1;

	private void emitFunction(long entry, String fn, String title, List<Instruction> body, StringBuilder sb,
			TreeMap<Long, String> owner) {
		emitEntry = entry;
		Set<Long> labels = new HashSet<>();
		for (Instruction ins : body) {
			labels.add(ins.getAddress().getOffset());
			owner.putIfAbsent(ins.getAddress().getOffset(), fn);
			codeBytes.put(ins.getAddress().getOffset(), ins.getLength());
		}
		Set<String> uniques = new TreeSet<>();
		StringBuilder code = new StringBuilder();
		for (int i = 0; i < body.size(); i++) {
			Instruction ins = body.get(i);
			Instruction next = i + 1 < body.size() ? body.get(i + 1) : null;
			int start = code.length();
			emitInstruction(ins, next, labels, uniques, code);
			Integer disp = runDisp.get(ins.getAddress().getOffset());
			if (disp != null) {
				patchRunInstruction(ins, code, start, disp);
			}
		}
		emitEntry = -1;

		sb.append("/* ").append(title).append(" */\n");
		sb.append("void ").append(fn).append("(uint32_t at)\n{\n");
		if (!uniques.isEmpty()) {
			sb.append("\tuint64_t ").append(String.join(" = 0, ", uniques)).append(" = 0;\n");
		}
		sb.append("\tswitch (at) {\n");
		for (Instruction ins : body) {
			long a = ins.getAddress().getOffset();
			sb.append("\tcase 0x").append(Long.toHexString(a)).append(": goto L_").append(Long.toHexString(a)).append(";\n");
		}
		sb.append("\tdefault: cpu_fail(\"no instruction in ").append(fn).append(" at\", at);\n\t}\n");
		sb.append(code);
		sb.append("}\n\n");
	}

	private void emitInstruction(Instruction ins, Instruction next, Set<Long> labels, Set<String> uniques,
			StringBuilder c) {
		long at = ins.getAddress().getOffset();
		int realCs = realSegment(ins);
		c.append("L_").append(Long.toHexString(at)).append(": TRACE_INS(0x").append(Long.toHexString(at))
				.append("); /* ").append(ins.getAddress()).append(" ").append(ins.toString().replace("*/", "* /"))
				.append(" */\n");
		long hookAt = at >= secLo && at < secHi ? at - secLo + secVirt : at; // hooks name sections' code by virtual address
		if (hooks.contains(hookAt)) {
			hooked.add(hookAt);
			c.append("\twc_hook(0x").append(Long.toHexString(at)).append(");\n");
		}

		PcodeOp[] ops = ins.getPcode(false);
		boolean relative = false;
		for (PcodeOp op : ops) {
			if ((op.getOpcode() == PcodeOp.BRANCH || op.getOpcode() == PcodeOp.CBRANCH) && op.getInput(0).isConstant()) {
				relative = true;
			}
		}
		Long override = segmentOverride(ins);
		loadAddrOf.clear();
		segRegOf.clear();
		segmented.clear();
		addr32Seg = addr32Segment(ins);
		Segment own = driverSeg >= 0 ? null : segmentOf(at);
		inOverlay = own != null && own.overlay;
		relocValues = new HashSet<>();
		for (var r : relocs.subMap(at, at + ins.getLength()).values()) {
			relocValues.add((long) r);
		}
		Set<Long> swiOutputs = new HashSet<>();
		Map<Long, Varnode> segOfUnique = new HashMap<>(); // unique offset -> segment input of segment()
		callNextFake = callNextReal = -1;
		if (ins.getMnemonicString().startsWith("CALL") && driverSeg < 0) {
			// (X-Wing) relative to the CS the code runs with, at runtime, as the CPU pushes it: the same code is
			// entered with other segments than the one its address falls in (section 0's code at 1C3Ah:0031,
			// in its segment 1C1Bh as listed, far-called from section 19), and a return offset relative to the
			// listed segment returned elsewhere
			long after = at + ins.getLength();
			callNextFake = after & 0xffff;
			callNextReal = after - IMAGE_BASE;
			callFar = ins.getMnemonicString().equals("CALLF");
		}
		boolean ends = false;
		if (ins.getMnemonicString().equals("XLAT")) {
			// Ghidra's XLAT reads linear BX+AL, without a segment (DS, or the prefix's: Miles's AdLib
			// driver maps velocities through "cs: xlat", which read 0 from the interrupt vectors)
			xlatFixes++;
			long seg = override != null ? override : DS;
			String addr = "lin(rd(0x" + Long.toHexString(seg) + ", 2), (rd(0xc, 2) + rd(0x0, 1)) & 0xffff)";
			c.append("\twr(0x0, 1, ").append(inOverlay && seg == CS ? "mrd_code(" : "mrd(").append(addr).append(", 1));\n");
			ops = new PcodeOp[0];
		}
		for (int i = 0; i < ops.length; i++) {
			PcodeOp op = ops[i];
			if (relative) {
				c.append("P_").append(Long.toHexString(at)).append("_").append(i).append(":;\n");
			}
			ends = false;
			String line = translate(op, i, ins, realCs, override, labels, uniques, swiOutputs, segOfUnique);
			c.append('\t').append(line).append('\n');
			int opc = op.getOpcode();
			ends = opc == PcodeOp.BRANCH || opc == PcodeOp.BRANCHIND || opc == PcodeOp.RETURN;
		}
		if (relative) {
			c.append("P_").append(Long.toHexString(at)).append("_").append(ops.length).append(":;\n");
		}

		// Continue with the next instruction unless the p-code already left.
		if (!ends) {
			Address ft = ins.getFallThrough();
			if (ft == null) {
				// e.g. a call to a function that never returns
				c.append("\tcpu_fail(\"no fall-through after\", 0x").append(Long.toHexString(at)).append(");\n");
			}
			else if (next == null || next.getAddress().getOffset() != ft.getOffset()) {
				c.append('\t').append(jump(ft.getOffset(), labels)).append('\n');
			}
		}
	}

	private String translate(PcodeOp op, int index, Instruction ins, int realCs, Long override,
			Set<Long> labels, Set<String> uniques, Set<Long> swiOutputs, Map<Long, Varnode> segOfUnique) {
		long at = ins.getAddress().getOffset();
		Varnode out = op.getOutput();
		Varnode[] in = op.getInputs();
		int os = out != null ? out.getSize() : 0;
		String a = in.length > 0 ? val(in[0], uniques) : null;
		String b = in.length > 1 ? val(in[1], uniques) : null;
		int as = in.length > 0 ? in[0].getSize() : 0;
		switch (op.getOpcode()) {
			case PcodeOp.COPY:
				trackLoad(out, in[0]);
				if (callNextFake >= 0 && in[0].isConstant() && in[0].getSize() == 2 && in[0].getOffset() == callNextFake) {
					callNextFixes++;
					return set(out, realReturnOffset(), uniques);
				}
				if (out.isRegister() && out.getOffset() == CS && in[0].isUnique() && driverSeg >= 0) {
					return "/* CS stays: position-independent code */";
				}
				if (out.isRegister() && out.getOffset() == CS && in[0].isUnique()) {
					csFixes++;
					return set(out, "0x" + Integer.toHexString(realCs) + " + wc_reloc", uniques) + " /* real CS */";
				}
				return set(out, a, uniques);
			case PcodeOp.LOAD: {
				if (out.isUnique()) {
					loadAddrOf.put(out.getOffset(), in[1]);
				}
				// Overlay code reads its own constants (switch tables) through CS. At runtime the heap
				// overlaps the flattened overlays' addresses, so read them from the pristine image.
				Long segReg = in[1].isUnique() ? segRegOf.get(in[1].getOffset()) : null;
				if (inOverlay && segReg != null && segReg == CS) {
					codeReads++;
					return set(out, "mrd_code(" + val(in[1], uniques) + ", " + os + ")", uniques);
				}
				return set(out, "mrd(" + addr32(in[1], val(in[1], uniques)) + ", " + os + ")", uniques);
			}
			case PcodeOp.STORE:
				if (callNextFake >= 0 && in[2].isConstant() && in[2].getSize() == 2 && in[2].getOffset() == callNextFake) {
					callNextFixes++;
					return "mwr(" + b + ", 2, " + realReturnOffset() + ");";
				}
				return "mwr(" + addr32(in[1], b) + ", " + in[2].getSize() + ", " + val(in[2], uniques) + ");";
			case PcodeOp.INT_ADD: return set(out, a + " + " + b, uniques);
			case PcodeOp.INT_SUB: return set(out, a + " - " + b, uniques);
			case PcodeOp.INT_MULT: return set(out, a + " * " + b, uniques);
			case PcodeOp.INT_AND: return set(out, a + " & " + b, uniques);
			case PcodeOp.INT_OR: return set(out, a + " | " + b, uniques);
			case PcodeOp.INT_XOR: return set(out, a + " ^ " + b, uniques);
			// DIV and IDIV: the size is the dividend's, whose quotient must fit in half of it (wc_rt.h)
			case PcodeOp.INT_DIV:
				return set(out, "udiv(" + a + ", " + b + ", " + as + ", 0x" + Long.toHexString(at) + ")", uniques);
			case PcodeOp.INT_REM: return set(out, "urem(" + a + ", " + b + ", 0x" + Long.toHexString(at) + ")", uniques);
			case PcodeOp.INT_SDIV:
				return set(out, "sdiv(" + a + ", " + b + ", " + as + ", 0x" + Long.toHexString(at) + ")", uniques);
			case PcodeOp.INT_SREM:
				return set(out, "srem(" + a + ", " + b + ", " + as + ", 0x" + Long.toHexString(at) + ")", uniques);
			case PcodeOp.INT_LEFT: return set(out, "shl(" + a + ", " + b + ")", uniques);
			case PcodeOp.INT_RIGHT: return set(out, "shr(" + a + ", " + b + ")", uniques);
			case PcodeOp.INT_SRIGHT: return set(out, "sar(" + a + ", " + b + ", " + as + ")", uniques);
			case PcodeOp.INT_2COMP: return set(out, "0 - " + a, uniques);
			case PcodeOp.INT_NEGATE: return set(out, "~" + a, uniques);
			case PcodeOp.INT_EQUAL: return set(out, "(" + a + " == " + b + ")", uniques);
			case PcodeOp.INT_NOTEQUAL: return set(out, "(" + a + " != " + b + ")", uniques);
			case PcodeOp.INT_LESS: return set(out, "(" + a + " < " + b + ")", uniques);
			case PcodeOp.INT_LESSEQUAL: return set(out, "(" + a + " <= " + b + ")", uniques);
			case PcodeOp.INT_SLESS: return set(out, "(sx(" + a + ", " + as + ") < sx(" + b + ", " + as + "))", uniques);
			case PcodeOp.INT_SLESSEQUAL:
				return set(out, "(sx(" + a + ", " + as + ") <= sx(" + b + ", " + as + "))", uniques);
			case PcodeOp.INT_CARRY: return set(out, "carry(" + a + ", " + b + ", " + as + ")", uniques);
			case PcodeOp.INT_SCARRY: return set(out, "scarry(" + a + ", " + b + ", " + as + ")", uniques);
			case PcodeOp.INT_SBORROW: return set(out, "sborrow(" + a + ", " + b + ", " + as + ")", uniques);
			case PcodeOp.INT_ZEXT:
				trackLoad(out, in[0]);
				return set(out, a, uniques);
			case PcodeOp.INT_SEXT: return set(out, "(uint64_t)sx(" + a + ", " + as + ")", uniques);
			case PcodeOp.BOOL_NEGATE: return set(out, "!" + a, uniques);
			case PcodeOp.BOOL_AND: return set(out, "(" + a + " && " + b + ")", uniques);
			case PcodeOp.BOOL_OR: return set(out, "(" + a + " || " + b + ")", uniques);
			case PcodeOp.BOOL_XOR: return set(out, "((" + a + " != 0) != (" + b + " != 0))", uniques);
			case PcodeOp.POPCOUNT: return set(out, "(uint64_t)__builtin_popcountll(" + a + ")", uniques);
			case PcodeOp.SUBPIECE: return set(out, "shr(" + a + ", " + (in[1].getOffset() * 8) + ")", uniques);
			case PcodeOp.PIECE:
				return set(out, "shl(" + a + ", " + (in[1].getSize() * 8) + ") | " + b, uniques);

			case PcodeOp.CALLOTHER: {
				String name = currentProgram.getLanguage().getUserDefinedOpName((int) in[0].getOffset());
				switch (name) {
					case "segment": {
						if (out.isUnique()) {
							segOfUnique.put(out.getOffset(), in[1]);
						}
						String segValue = val(in[1], uniques);
						Long segReg = in[1].isRegister() ? in[1].getOffset() : null;
						if (override != null && isDefaultOperandSegment(in[1], in[2]) && in[1].getOffset() != override) {
							overrideFixes++;
							segValue = "rd(0x" + Long.toHexString(override) + ", 2) /* segment override */";
							segReg = override;
						}
						else if (override == null && in[1].isRegister() && in[1].getOffset() == DS && bpOperand(ins)) {
							// Ghidra reads some forms through DS (CALLF [BP-4] in Borland's int86), but a
							// BP-based operand's default segment is SS
							bpFixes++;
							segValue = "rd(0x" + Long.toHexString(SS) + ", 2) /* BP-based: SS */";
							segReg = SS;
						}
						if (out.isUnique() && segReg != null) {
							segRegOf.put(out.getOffset(), segReg);
						}
						if (out.isUnique()) {
							segmented.add(out.getOffset());
						}
						return set(out, "lin(" + segValue + ", " + val(in[2], uniques) + ")", uniques);
					}
					case "swi":
						if (out != null && out.isUnique()) {
							swiOutputs.add(out.getOffset());
						}
						return "cpu_int(" + val(in[1], uniques) + ", 0x" + Long.toHexString(at) + ", 0x" +
							Long.toHexString(at + ins.getLength()) + ");";
					case "in":
						return set(out, "port_in(" + val(in[1], uniques) + ", " + os + ")", uniques);
					case "out":
						return "port_out(" + val(in[1], uniques) + ", " + val(in[2], uniques) + ", " + in[2].getSize() + ");";
					case "LOCK":
					case "UNLOCK":
						return "/* " + name + " */";
					default:
						unhandled++;
						return "cpu_fail(\"unhandled CALLOTHER " + name + " at\", 0x" + Long.toHexString(at) + ");";
				}
			}

			case PcodeOp.BRANCH:
				if (in[0].isConstant()) {
					return "goto P_" + Long.toHexString(at) + "_" + (index + (int) in[0].getOffset()) + ";";
				}
				return jump(nearTarget(ins, in[0].getAddress()), labels);
			case PcodeOp.CBRANCH: {
				String target = in[0].isConstant()
						? "goto P_" + Long.toHexString(at) + "_" + (index + (int) in[0].getOffset()) + ";"
						: jump(nearTarget(ins, in[0].getAddress()), labels);
				return "if (" + b + ") " + target;
			}
			case PcodeOp.BRANCHIND:
				if (ins.getMnemonicString().equals("JMPF") && in[0].isUnique() && loadAddrOf.containsKey(in[0].getOffset())) {
					// Ghidra models "JMP FAR m16:16" as a near jump to the offset word; load the far pointer.
					farJumpFixes++;
					String addr = val(loadAddrOf.get(in[0].getOffset()), uniques);
					return "{ uint64_t fa = " + addr + "; uint64_t fseg = mrd(fa + 2, 2); wr(0x102, 2, fseg); " +
						switchJump(ins, "lin(fseg, mrd(fa, 2))", labels) + " }";
				}
				if (addr32Seg != null && ins.getMnemonicString().equals("JMP")) {
					return switchJump(ins, "lin(rd(0x102, 2), (" + a + ") & 0xffff)", labels);
				}
				return farCs(in[0], segOfUnique, uniques) + switchJump(ins, a, labels);
			case PcodeOp.CALL: {
				long t = nearTarget(ins, in[0].getAddress());
				String call = driverSeg < 0 && dynamic(t) ? runDynamic(t)
						: entries.containsKey(t) && (driverSeg >= 0 || emitted(t)) ? entries.get(t) + "(0x" + Long.toHexString(t) + ");"
						: "run_code(0x" + Long.toHexString(t) + ");";
				return pushRet(ins, at) + call + " pop_ret();";
			}
			case PcodeOp.CALLIND:
				if (in[0].isUnique() && swiOutputs.contains(in[0].getOffset())) {
					return "/* interrupt handled by cpu_int */";
				}
				if (addr32Seg != null && ins.getMnemonicString().equals("CALL")) {
					return pushRet(ins, at) + "run((uint32_t)lin(rd(0x102, 2), (" + a + ") & 0xffff)); pop_ret();";
				}
				return farCs(in[0], segOfUnique, uniques) + pushRet(ins, at) + "run((uint32_t)" + a + "); pop_ret();";
			case PcodeOp.RETURN:
				if (ins.getMnemonicString().equals("IRET")) {
					// Ghidra's IRET pops the flags into the flags word only; unpack them into CF, IF, ...
					iretFixes++;
					return "set_flags_word(rd(0x280, 2)); return;";
				}
				if (pushReturn(ins) && in.length > 0) {
					// "push dx; push ax; retf" (Privateer's sound code): a jump to what was pushed; unless that is
					// where the current call returns to (Microsoft C's __chkstk pops its return address, moves SP
					// down by the frame and returns with "push dx; push cx; retf")
					pushReturns++;
					return "{ uint32_t pt = (uint32_t)" + a + "; if (!returns_here(pt)) run(pt); return; }";
				}
				if (in.length > 0) {
					// (X-Wing) any return can go elsewhere than the current call's return: the overlay manager's
					// path parser (17df:0303) pushes 0338h, jumps to a handler and its "ret" lands there; a plain
					// C return went back to the far caller with 18h bytes left on the stack, so the manager popped
					// a wrong DS and the flight section ran with it (a fatal error at launch). Ghidra's RET n and
					// RETF n leave the bare offset as the target (RET and RETF a linear address): add CS
					String t = ins.getNumOperands() > 0 ? "lin(rd(0x102, 2), (uint16_t)(" + a + "))" : a;
					return "{ uint32_t pt = (uint32_t)" + t + "; if (!returns_here(pt)) run(pt); return; }";
				}
				return "return;";
			default:
				unhandled++;
				return "cpu_fail(\"unhandled p-code " + op.getMnemonic() + " at\", 0x" + Long.toHexString(at) + ");";
		}
	}

	/**
	 * Ghidra's 16-bit x86 model drops the segment override prefix for some instruction forms
	 * (e.g. "CALLF ES:[BX+2]" reads through DS). The prefix from the instruction bytes.
	 */
	private static Long segmentOverride(Instruction ins) {
		try {
			for (byte b : ins.getBytes()) {
				switch (b & 0xff) {
					case 0x26: return ES;
					case 0x2e: return CS;
					case 0x36: return SS;
					case 0x3e: return DS;
					case 0xf0: case 0xf2: case 0xf3: continue; // LOCK, REPNE, REP
					default: return null;
				}
			}
		}
		catch (Exception e) {
			// no bytes
		}
		return null;
	}

	/** A RETF right after two pushes (or one 32-bit push) or a RET right after one: a jump through the
	 * stack, not a return. */
	private boolean pushReturn(Instruction ins) {
		String m = ins.getMnemonicString();
		int words = m.equals("RETF") ? 2 : m.equals("RET") ? 1 : 0;
		if (words == 0 || ins.getNumOperands() > 0) {
			return false;
		}
		long expect = ins.getAddress().getOffset();
		Instruction p = ins;
		while (words > 0) {
			p = getInstructionBefore(p.getAddress());
			if (p == null || !p.getMnemonicString().equals("PUSH") || p.getAddress().getOffset() + p.getLength() != expect) {
				return false;
			}
			expect = p.getAddress().getOffset();
			words -= p.toString().matches("PUSH E[A-Z]{2}") ? 2 : 1; // a 32-bit register: two words
		}
		return words == 0;
	}

	/** An instruction with a BP-based memory operand ([BP...], [EBP...]). */
	private static boolean bpOperand(Instruction ins) {
		String s = ins.toString();
		return s.contains("[BP") || s.contains("[EBP");
	}

	/** A memory operand's default segment (DS, or SS for BP-based); stack accesses use SS:SP. */
	private static boolean isDefaultOperandSegment(Varnode seg, Varnode offset) {
		if (!seg.isRegister()) {
			return false;
		}
		if (seg.getOffset() == DS) {
			return true;
		}
		return seg.getOffset() == SS && !(offset.isRegister() && offset.getOffset() == SP);
	}

	private void trackLoad(Varnode out, Varnode in) {
		if (out != null && out.isUnique() && in.isUnique() && loadAddrOf.containsKey(in.getOffset())) {
			loadAddrOf.put(out.getOffset(), loadAddrOf.get(in.getOffset()));
		}
	}

	/** An indirect far transfer computes its target with segment(seg, off): load CS with seg first. */
	private String farCs(Varnode target, Map<Long, Varnode> segOfUnique, Set<String> uniques) {
		if (!target.isUnique()) {
			return "";
		}
		Varnode seg = segOfUnique.get(target.getOffset());
		if (seg == null || seg.isRegister() && seg.getOffset() == CS) {
			return "";
		}
		return "wr(0x102, 2, " + val(seg, uniques) + "); ";
	}

	/**
	 * The target of a relative near CALL/JMP/Jcc: the next instruction plus the signed displacement.
	 * Ghidra wraps the displacement within its own CS (the address rounded down to 64 KB), so a call
	 * across that boundary (e.g. from 2fd2:0554 back to 2fd2:0047) lands 64 KB off. Ghidra's target
	 * still has the right offset modulo 64 KB, so the displacement can be recovered from it.
	 */
	private long nearTarget(Instruction ins, Address target) {
		long t = target.getOffset();
		if (driverSeg >= 0 || !isRelative(ins)) {
			return t;
		}
		long next = ins.getAddress().getOffset() + ins.getLength();
		long real = next + (short) ((t - next) & 0xffff);
		if (real != t) {
			nearWrapFixes++;
		}
		return real;
	}

	/** CALL rel16, JMP rel16/rel8, Jcc rel8, LOOP/JCXZ (after any prefixes). */
	private static boolean isRelative(Instruction ins) {
		try {
			for (byte b : ins.getBytes()) {
				int op = b & 0xff;
				if (op == 0x26 || op == 0x2e || op == 0x36 || op == 0x3e || op == 0xf0 || op == 0xf2 || op == 0xf3) {
					continue;
				}
				return op == 0xe8 || op == 0xe9 || op == 0xeb || (op >= 0x70 && op <= 0x7f) || (op >= 0xe0 && op <= 0xe3);
			}
		}
		catch (Exception e) {
			// no bytes
		}
		return false;
	}

	/** Indirect jump: known targets in this function become gotos, anything else goes through run(). */
	private String switchJump(Instruction ins, String target, Set<Long> labels) {
		StringBuilder sb = new StringBuilder("switch (code_addr(" + target + ")) {");
		Set<Long> seen = new HashSet<>();
		for (Reference r : getReferencesFrom(ins.getAddress())) {
			long t = r.getToAddress().getOffset();
			if (r.getReferenceType().isJump() && labels.contains(t) && seen.add(t)) {
				sb.append(" case 0x").append(Long.toHexString(t)).append(": goto L_").append(Long.toHexString(t)).append(";");
			}
		}
		// A jump to the address the current call is expected to return to is a return (e.g. Borland's
		// _setargv saves its return address and later jumps through it).
		return sb.append(" default: if (returns_here((uint32_t)(").append(target).append("))) return; run((uint32_t)")
				.append(target).append("); return; }").toString();
	}

	private String jump(long target, Set<Long> labels) {
		if (driverSeg < 0 && dynamic(target)) {
			return "{ " + runDynamic(target) + " return; }";
		}
		return labels.contains(target) ? "goto L_" + Long.toHexString(target) + ";"
				: "{ run_code(0x" + Long.toHexString(target) + "); return; }";
	}

	// ---- varnodes ----

	private String val(Varnode v, Set<String> uniques) {
		int s = v.getSize();
		if (v.isConstant()) {
			if (s == 2 && relocValues.contains(v.getOffset())) {
				relocConstants++;
				return "((0x" + Long.toHexString(v.getOffset()) + "ULL + " + relocVar + ") & 0xffff)";
			}
			return "0x" + Long.toHexString(v.getOffset() & mask(s)) + "ULL";
		}
		if (v.isRegister()) {
			return "rd(0x" + Long.toHexString(v.getOffset()) + ", " + s + ")";
		}
		if (v.isUnique()) {
			String u = "u" + Long.toHexString(v.getOffset());
			uniques.add(u);
			return s >= 8 ? u : "(" + u + " & 0x" + Long.toHexString(mask(s)) + "ULL)";
		}
		if (v.isAddress()) {
			return "mrd(0x" + Long.toHexString(v.getOffset()) + ", " + s + ")";
		}
		unhandled++;
		return "0 /* unhandled varnode " + v + " */";
	}

	private String set(Varnode out, String expr, Set<String> uniques) {
		int s = out.getSize();
		if (out.isRegister()) {
			return "wr(0x" + Long.toHexString(out.getOffset()) + ", " + s + ", " + expr + ");";
		}
		if (out.isUnique()) {
			String u = "u" + Long.toHexString(out.getOffset());
			uniques.add(u);
			return u + " = (uint64_t)(" + expr + ")" + (s >= 8 ? "" : " & 0x" + Long.toHexString(mask(s)) + "ULL") + ";";
		}
		if (out.isAddress()) {
			return "mwr(0x" + Long.toHexString(out.getOffset()) + ", " + s + ", " + expr + ");";
		}
		unhandled++;
		return "/* unhandled output " + out + " */";
	}

	private static long mask(int size) {
		return size >= 8 ? -1L : (1L << (size * 8)) - 1;
	}

	private static String fname(long linear) {
		return "F_" + Long.toHexString(linear);
	}

	// ---- whole program ----

	/** A generated file with the prototypes of the functions it uses, not all of wc_gen.h: that gains
	 * entries in every discover round, and a file then only changes when its own code does. */
	private static String withPrototypes(String body) {
		TreeSet<String> used = new TreeSet<>();
		Matcher m = FUNCTION_NAME.matcher(body);
		while (m.find()) {
			used.add(m.group());
		}
		StringBuilder sb = new StringBuilder("#include \"wc_rt.h\"\n\n");
		for (String fn : used) {
			sb.append("void ").append(fn).append("(uint32_t at);\n");
		}
		return sb.append("\n").append(body).toString();
	}

	private static final Pattern FUNCTION_NAME = Pattern.compile("\\bF_[0-9a-f]+\\b");

	private void writeHeaderAndDispatch(Path out, TreeMap<Long, String> owner, JsonObject manifest) throws Exception {
		StringBuilder h = new StringBuilder("/* Generated by WcRecomp.java. */\n#pragma once\n#include <stdint.h>\n\n");
		for (String fn : new TreeSet<>(entries.values())) {
			h.append("void ").append(fn).append("(uint32_t at);\n");
		}
		writeIfChanged(out.resolve("wc_gen.h"), h.toString());

		StringBuilder d = new StringBuilder("/* Generated by WcRecomp.java: instruction address -> function. */\n");
		d.append("#include \"wc_rt.h\"\n#include \"wc_gen.h\"\n\n");
		d.append("const uint32_t wc_code_count = ").append(owner.size()).append(";\n");
		d.append("const uint32_t wc_code_addr[] = {\n");
		for (long a : owner.keySet()) {
			d.append("0x").append(Long.toHexString(a)).append(",\n");
		}
		d.append("};\nvoid (*const wc_code_func[])(uint32_t) = {\n");
		for (String fn : owner.values()) {
			d.append(fn).append(",\n");
		}
		d.append("};\n");
		// Overlay code always runs with CS = its segment; the rest of the program is the original image.
		// Anything else is code the program loaded at runtime.
		List<Integer> ovl = new ArrayList<>();
		for (JsonElement e : manifest.getAsJsonArray("overlays")) {
			ovl.add(e.getAsJsonObject().get("seg").getAsInt());
		}
		d.append("const uint32_t wc_overlay_count = ").append(ovl.size()).append(";\n");
		d.append("const uint16_t wc_overlay_seg[] = {");
		for (int seg : ovl) {
			d.append(" 0x").append(Integer.toHexString(seg)).append(",");
		}
		d.append(ovl.isEmpty() ? " 0 };\n" : " };\n");
		int size = manifest.has("programSize") ? manifest.get("programSize").getAsInt()
				: ovl.stream().min(Integer::compare).orElse(0) * 16;
		d.append("const uint32_t wc_program_size = 0x").append(Integer.toHexString(size)).append(";\n");
		writeIfChanged(out.resolve("wc_dispatch.c"), d.toString());
	}

	/** The relocated image as Ghidra loaded it, from linear 0x10000. */
	private void writeImage(Path out) throws Exception {
		long end = IMAGE_BASE;
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.isInitialized() && b.getStart() instanceof SegmentedAddress) {
				end = Math.max(end, b.getEnd().getOffset() + 1);
			}
		}
		byte[] image = new byte[(int) (end - IMAGE_BASE)];
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			if (b.isInitialized() && b.getStart() instanceof SegmentedAddress) {
				byte[] bytes = new byte[(int) b.getSize()];
				b.getBytes(b.getStart(), bytes);
				System.arraycopy(bytes, 0, image, (int) (b.getStart().getOffset() - IMAGE_BASE), bytes.length);
			}
		}
		Files.write(out.resolve("image.bin"), image);
	}

	private void writeRelocs(Path out) throws Exception {
		java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(relocs.size() * 4).order(java.nio.ByteOrder.LITTLE_ENDIAN);
		for (long a : relocs.keySet()) {
			buf.putInt((int) a);
		}
		Files.write(out.resolve("relocs.bin"), buf.array());
	}

	/**
	 * The segment an instruction runs in. Segments can overlap by a few bytes (e.g. the end of
	 * segment 0000 and the start of 03be), so Ghidra's segment for the instruction wins when it is
	 * one of the program's segments; otherwise the manifest's innermost segment.
	 */
	private int realSegment(Instruction ins) {
		long at = ins.getAddress().getOffset();
		Segment seg = null;
		if (ins.getAddress() instanceof SegmentedAddress sa) {
			for (Segment s : segments) {
				if (s.seg == sa.getSegment() && s.start <= at && at < s.end) {
					seg = s;
				}
			}
		}
		if (seg == null) {
			seg = segmentOf(at);
		}
		// (X-Wing) code runs with the CS it was entered with: a function that starts before the segment its
		// address falls in is still its own segment's (section 0's 1514h runs a few bytes past 154D0h, where
		// a module whose first function is further on starts; its far calls pushed return offsets relative
		// to 154Dh and returned 390h bytes short)
		if (seg != null && emitEntry >= 0 && emitEntry < seg.start) {
			Segment e = segmentOf(emitEntry);
			if (e != null && at - e.seg * 16L < 0x10000) {
				return e.seg;
			}
		}
		return seg != null ? seg.seg : (int) (at >> 4);
	}

	private Segment segmentOf(long linear) {
		Segment best = null;
		for (Segment s : segments) {
			if (s.start <= linear && linear < s.end && (best == null || s.start > best.start)) {
				best = s;
			}
		}
		return best;
	}

	private int loadSegment(JsonObject manifest) {
		JsonObject entry = manifest.getAsJsonObject("entry");
		var it = currentProgram.getSymbolTable().getExternalEntryPointIterator();
		while (it.hasNext()) {
			Address a = it.next();
			if (a instanceof SegmentedAddress sa && sa.getSegmentOffset() == entry.get("ip").getAsInt()) {
				return sa.getSegment() - entry.get("cs").getAsInt();
			}
		}
		throw new IllegalStateException("cannot find the program entry point");
	}
}
