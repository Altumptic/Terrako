/**
 * Builds a tiny, completely benign 64-bit PE training sample (`terrako-training.exe`) so
 * newcomers can practise disassembly, pseudocode, strings, and renaming on a real PE file
 * without needing any external sample. Pure JS, no network, no execution.
 */

const fs = require("node:fs");
const path = require("node:path");

function buildTrainingPeBytes() {
  const fileAlign = 0x200;
  const sectAlign = 0x1000;
  const peOff = 0x40;
  const optOff = peOff + 24;
  const optSize = 0xf0;
  const sectOff = optOff + optSize;
  const rawCodeOff = fileAlign;
  const rawCodeSize = 0x400;
  const buf = Buffer.alloc(rawCodeOff + rawCodeSize, 0);

  // DOS header
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOff, 0x3c);

  // PE signature + COFF header (AMD64, 1 section)
  buf.write("PE\0\0", peOff, "ascii");
  buf.writeUInt16LE(0x8664, peOff + 4);
  buf.writeUInt16LE(1, peOff + 6);
  buf.writeUInt16LE(optSize, peOff + 20);
  buf.writeUInt16LE(0x0022, peOff + 22); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional header PE32+
  buf.writeUInt16LE(0x020b, optOff);
  buf.writeUInt32LE(rawCodeSize, optOff + 4);
  buf.writeUInt32LE(sectAlign, optOff + 16); // EntryPoint RVA = 0x1000
  buf.writeUInt32LE(sectAlign, optOff + 20); // BaseOfCode
  buf.writeBigUInt64LE(0x140000000n, optOff + 24); // ImageBase
  buf.writeUInt32LE(sectAlign, optOff + 32);
  buf.writeUInt32LE(fileAlign, optOff + 36);
  buf.writeUInt16LE(6, optOff + 40);
  buf.writeUInt16LE(6, optOff + 48);
  buf.writeUInt32LE(sectAlign * 2, optOff + 56); // SizeOfImage
  buf.writeUInt32LE(fileAlign, optOff + 60); // SizeOfHeaders
  buf.writeUInt16LE(3, optOff + 68); // CONSOLE
  buf.writeUInt16LE(0x8160, optOff + 70); // DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA | TERMINAL_SERVER_AWARE
  buf.writeUInt32LE(16, optOff + 108); // NumberOfRvaAndSizes
  // Import directory (entry 1) at RVA 0x1100, size 40
  buf.writeUInt32LE(0x1100, optOff + 112 + 8);
  buf.writeUInt32LE(40, optOff + 112 + 12);

  // Section header ".text"
  buf.write(".text", sectOff, "ascii");
  buf.writeUInt32LE(rawCodeSize, sectOff + 8);
  buf.writeUInt32LE(sectAlign, sectOff + 12);
  buf.writeUInt32LE(rawCodeSize, sectOff + 16);
  buf.writeUInt32LE(rawCodeOff, sectOff + 20);
  buf.writeUInt32LE(0xe0000020, sectOff + 36); // CODE | EXECUTE | READ | WRITE

  // Entry function at RVA 0x1000: calls verify_pin (0x1030), then prints status and returns.
  // sub rsp, 0x28; call +0x27 (0x1030); lea rcx, [rip+0x1b0] (0x11c0); call qword ptr [rip+0x142] (0x1160); add rsp, 0x28; ret
  const entry = [
    0x48, 0x83, 0xec, 0x28,
    0xe8, 0x27, 0x00, 0x00, 0x00,
    0x48, 0x8d, 0x0d, 0xb0, 0x01, 0x00, 0x00,
    0xff, 0x15, 0x4a, 0x01, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x28,
    0xc3,
  ];
  Buffer.from(entry).copy(buf, rawCodeOff);

  // verify_pin at RVA 0x1030: simple deterministic check returning 1 when input == 0x2026 else 0
  // mov eax, ecx; xor eax, 0x2026; test eax, eax; sete al; movzx eax, al; ret
  const verifyPin = [
    0x89, 0xc8,
    0x35, 0x26, 0x20, 0x00, 0x00,
    0x85, 0xc0,
    0x0f, 0x94, 0xc0,
    0x0f, 0xb6, 0xc0,
    0xc3,
  ];
  Buffer.from(verifyPin).copy(buf, rawCodeOff + 0x30);

  // Import directory at RVA 0x1100
  buf.writeUInt32LE(0x1140, rawCodeOff + 0x100); // OriginalFirstThunk
  buf.writeUInt32LE(0x1180, rawCodeOff + 0x10c); // Name
  buf.writeUInt32LE(0x1160, rawCodeOff + 0x110); // FirstThunk (IAT slot)
  buf.writeUInt32LE(0x1190, rawCodeOff + 0x140);
  buf.writeUInt32LE(0x1190, rawCodeOff + 0x160);
  buf.write("KERNEL32.dll\0", rawCodeOff + 0x180, "ascii");
  buf.writeUInt16LE(0, rawCodeOff + 0x190);
  buf.write("OutputDebugStringA\0", rawCodeOff + 0x192, "ascii");

  // Training strings
  buf.write("TERRAKO-TRAINING-2026\0", rawCodeOff + 0x1c0, "ascii");
  buf.write("PIN accepted — rename verify_pin!\0", rawCodeOff + 0x1e0, "ascii");
  buf.write("Wrong PIN — inspect xor 0x2026\0", rawCodeOff + 0x210, "ascii");

  return buf;
}

function writeTrainingSample(dataDir) {
  const dest = path.join(dataDir, "terrako-training.exe");
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(dest, buildTrainingPeBytes());
  return dest;
}

module.exports = { buildTrainingPeBytes, writeTrainingSample };
