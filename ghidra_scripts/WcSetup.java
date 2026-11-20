// Pre-analysis setup for BWING.EXE and its sections' analysis programs (S00.EXE ...): pins DS to DGROUP
// in all code, takes the parts of the overlay area that aren't this program's out of memory (so jumps
// into other sections don't decode zeros as code) and seeds the section's thunk targets as functions.
// Args: <manifest folder> (the program's manifest is <folder>/<program name without .EXE>.json)
//@category WC

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.SegmentedAddress;
import ghidra.program.model.address.SegmentedAddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;

public class WcSetup extends GhidraScript {

	/** The program's manifest: <folder>/<program name without extension>.json. */
	static Path manifestPath(String arg, String program) {
		Path p = Path.of(arg);
		return Files.isDirectory(p) ? p.resolve(program.replaceAll("\\.[^.]*$", "") + ".json") : p;
	}

	@Override
	protected void run() throws Exception {
		JsonObject manifest = JsonParser.parseString(Files.readString(manifestPath(getScriptArgs()[0],
			currentProgram.getName()))).getAsJsonObject();
		SegmentedAddressSpace space =
			(SegmentedAddressSpace) currentProgram.getAddressFactory().getDefaultAddressSpace();
		int load = loadSegment(manifest);
		println("WcSetup: load segment " + Integer.toHexString(load));

		// Ghidra's switch analysis reads CS-relative jump tables from the wrong segment and
		// creates bogus code and function starts from them; WcSwitches.java does this instead.
		setAnalysisOption(currentProgram, "Decompiler Switch Analysis", "false");

		// The overlay area, but for this program's section and its ancestors
		JsonObject area = manifest.getAsJsonObject("area");
		long lo = (load + area.get("lo").getAsInt()) * 16L, hi = (load + area.get("hi").getAsInt()) * 16L;
		java.util.List<long[]> keep = new java.util.ArrayList<>();
		for (JsonElement e : manifest.getAsJsonArray("lineage")) {
			JsonObject s = e.getAsJsonObject();
			long start = (load + s.get("seg").getAsInt()) * 16L;
			keep.add(new long[] { start, start + s.get("paras").getAsInt() * 16L });
		}
		keep.sort((a, b) -> Long.compare(a[0], b[0]));
		long from = lo;
		int removed = 0;
		for (long[] k : keep) {
			removed += removeRange(from, k[0]);
			from = Math.max(from, k[1]);
		}
		removed += removeRange(from, hi);
		println("WcSetup: removed " + removed + " bytes of the overlay area from memory");

		JsonElement dgroup = manifest.get("dgroup");
		if (dgroup != null && !dgroup.isJsonNull()) {
			Register ds = currentProgram.getRegister("DS");
			ProgramContext ctx = currentProgram.getProgramContext();
			BigInteger dsValue = BigInteger.valueOf(load + dgroup.getAsInt());
			for (JsonElement e : manifest.getAsJsonArray("segments")) {
				JsonObject s = e.getAsJsonObject();
				String kind = s.get("kind").getAsString();
				int size = s.get("size").getAsInt();
				if (!kind.equals("code") || size == 0) {
					continue;
				}
				int seg = load + s.get("seg").getAsInt();
				Address start = space.getAddress(seg, s.get("minOff").getAsInt());
				Address end = space.getAddress(seg, size - 1);
				if (currentProgram.getMemory().contains(start) && currentProgram.getMemory().contains(end) &&
						start.compareTo(end) <= 0) {
					ctx.setValue(ds, start, end, dsValue);
				}
			}
			println("WcSetup: DS = " + dsValue.toString(16) + " in code segments");
		}

		JsonElement section = manifest.get("section");
		if (section != null && !section.isJsonNull()) {
			JsonObject sec = section.getAsJsonObject();
			int index = sec.get("index").getAsInt(), count = 0;
			for (JsonElement e : sec.getAsJsonArray("thunks")) {
				JsonObject t = e.getAsJsonObject();
				int seg = load + t.get("targetSeg").getAsInt(), off = t.get("targetOff").getAsInt();
				Address addr = space.getAddress(seg, off);
				String name = String.format("s%02d_%04x_%04x", index, seg - load, off);
				disassemble(addr);
				Function f = getFunctionAt(addr);
				if (f == null) {
					f = createFunction(addr, name);
				}
				else if (f.getSymbol().getSource() == SourceType.DEFAULT) {
					f.setName(name, SourceType.ANALYSIS);
				}
				if (f != null) {
					setPlateComment(addr, String.format("Section %d (overlay %d), called through the thunk at %04x:%04x",
						index, sec.get("number").getAsInt(), t.get("seg").getAsInt(), t.get("off").getAsInt()));
					count++;
				}
			}
			println("WcSetup: seeded " + count + " thunk targets of section " + index);
		}
	}

	/** Takes [lo, hi) (linear) out of memory; returns the bytes removed. */
	private int removeRange(long lo, long hi) throws Exception {
		if (lo >= hi) {
			return 0;
		}
		Memory mem = currentProgram.getMemory();
		int removed = 0;
		for (MemoryBlock b : mem.getBlocks()) {
			if (!(b.getStart() instanceof SegmentedAddress)) {
				continue;
			}
			long s = b.getStart().getOffset(), e = b.getEnd().getOffset() + 1;
			if (e <= lo || s >= hi) {
				continue;
			}
			MemoryBlock block = b;
			if (s < lo) {
				mem.split(block, block.getStart().add(lo - s));
				block = mem.getBlock(block.getStart().add(lo - s));
				s = lo;
			}
			if (e > hi) {
				mem.split(block, block.getStart().add(hi - s));
				block = mem.getBlock(block.getStart());
			}
			removed += (int) block.getSize();
			mem.removeBlock(block, monitor);
		}
		return removed;
	}

	/** The segment the MZ loader placed the image at, derived from the program entry point. */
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
