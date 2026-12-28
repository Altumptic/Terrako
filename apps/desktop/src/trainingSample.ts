/**
 * Tiny, benign 64-bit PE training sample for the browser/WASM build (`terrako-training.exe`).
 * On desktop Electron, `window.paranoia.trainingSamplePath()` writes the same bytes to disk so
 * the native engine opens it directly.
 */
export function buildTrainingPeBuffer(): ArrayBuffer {
  const fileAlign = 0x200;
  const sectAlign = 0x1000;
  const peOff = 0x40;
  const optOff = peOff + 24;
  const optSize = 0xf0;
  const sectOff = optOff + optSize;
  const rawCodeOff = fileAlign;
  const rawCodeSize = 0x400;
  const arr = new Uint8Array(rawCodeOff + rawCodeSize);
  const view = new DataView(arr.buffer);
  const putStr = (off: number, s: string) => {
    for (let i = 0; i < s.length; i++) arr[off + i] = s.charCodeAt(i);
  };
  putStr(0, "MZ");
  view.setUint32(0x3c, peOff, true);
  putStr(peOff, "PE\0\0");
  view.setUint16(peOff + 4, 0x8664, true);
  view.setUint16(peOff + 6, 1, true);
  view.setUint16(peOff + 20, optSize, true);
  view.setUint16(peOff + 22, 0x0022, true);
  view.setUint16(optOff, 0x020b, true);
  view.setUint32(optOff + 4, rawCodeSize, true);
  view.setUint32(optOff + 16, sectAlign, true);
  view.setUint32(optOff + 20, sectAlign, true);
  view.setBigUint64(optOff + 24, 0x140000000n, true);
  view.setUint32(optOff + 32, sectAlign, true);
  view.setUint32(optOff + 36, fileAlign, true);
  view.setUint16(optOff + 40, 6, true);
  view.setUint16(optOff + 48, 6, true);
  view.setUint32(optOff + 56, sectAlign * 2, true);
  view.setUint32(optOff + 60, fileAlign, true);
  view.setUint16(optOff + 68, 3, true);
  view.setUint16(optOff + 70, 0x8160, true);
  view.setUint32(optOff + 108, 16, true);
  view.setUint32(optOff + 112 + 8, 0x1100, true);
  view.setUint32(optOff + 112 + 12, 40, true);
  putStr(sectOff, ".text");
  view.setUint32(sectOff + 8, rawCodeSize, true);
  view.setUint32(sectOff + 12, sectAlign, true);
  view.setUint32(sectOff + 16, rawCodeSize, true);
  view.setUint32(sectOff + 20, rawCodeOff, true);
  view.setUint32(sectOff + 36, 0xe0000020, true);
  arr.set(
    [0x48, 0x83, 0xec, 0x28, 0xe8, 0x27, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x0d, 0xb0, 0x01, 0x00, 0x00, 0xff, 0x15, 0x4a, 0x01, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0xc3],
    rawCodeOff,
  );
  arr.set([0x89, 0xc8, 0x35, 0x26, 0x20, 0x00, 0x00, 0x85, 0xc0, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3], rawCodeOff + 0x30);
  view.setUint32(rawCodeOff + 0x100, 0x1140, true);
  view.setUint32(rawCodeOff + 0x10c, 0x1180, true);
  view.setUint32(rawCodeOff + 0x110, 0x1160, true);
  view.setUint32(rawCodeOff + 0x140, 0x1190, true);
  view.setUint32(rawCodeOff + 0x160, 0x1190, true);
  putStr(rawCodeOff + 0x180, "KERNEL32.dll\0");
  view.setUint16(rawCodeOff + 0x190, 0, true);
  putStr(rawCodeOff + 0x192, "OutputDebugStringA\0");
  putStr(rawCodeOff + 0x1c0, "TERRAKO-TRAINING-2026\0");
  putStr(rawCodeOff + 0x1e0, "PIN accepted — rename verify_pin!\0");
  putStr(rawCodeOff + 0x210, "Wrong PIN — inspect xor 0x2026\0");
  return arr.buffer;
}
