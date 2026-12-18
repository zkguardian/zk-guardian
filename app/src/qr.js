// qr.js - show any ZKG1 code as a QR code, and scan one with the camera.
// Works offline: qrcode-generator draws, jsQR reads (BarcodeDetector when the
// browser has it). Codes hold only public or receiver-encrypted data, so a QR
// on screen exposes nothing that copy-paste doesn't.
import qrcode from 'qrcode-generator';
import jsQR from 'jsqr';

export function qrSvg(text) {
  const q = qrcode(0, text.length > 1200 ? 'L' : 'M');
  q.addData(text, 'Byte'); q.make();
  const n = q.getModuleCount(), m = 4, size = n + 2 * m;
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${c + m} ${r + m}h1v1h-1z`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}

let active = null;
export function stopScan() {
  if (!active) return;
  active.stop = true; active.stream?.getTracks().forEach((t) => t.stop()); active.el?.remove(); active = null;
}

// Opens the rear camera in an overlay; calls onCode(text) with the first ZKG1 code seen.
export async function scan(onCode, onError) {
  stopScan();
  const el = document.createElement('div');
  el.className = 'scanner';
  el.innerHTML = '<video playsinline muted></video><p>Point the camera at the QR code on the other phone.</p><button class="go">Cancel</button>';
  document.body.appendChild(el);
  const st = (active = { el, stop: false });
  el.querySelector('button').onclick = stopScan;
  try {
    st.stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false });
  } catch (e) { stopScan(); onError('Could not open the camera. Allow camera access, or paste the code instead.'); return; }
  const video = el.querySelector('video');
  video.srcObject = st.stream; await video.play().catch(() => {});
  const det = 'BarcodeDetector' in window ? new window.BarcodeDetector({ formats: ['qr_code'] }) : null;
  const canvas = document.createElement('canvas'), ctx = canvas.getContext('2d', { willReadFrequently: true });
  const tick = async () => {
    if (st.stop) return;
    if (video.readyState >= 2) {
      let text = null;
      try {
        if (det) text = (await det.detect(video))[0]?.rawValue || null;
        else {
          const w = video.videoWidth, h = video.videoHeight, k = Math.min(1, 1280 / Math.max(w, h));
          canvas.width = Math.round(w * k); canvas.height = Math.round(h * k);
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          text = jsQR(ctx.getImageData(0, 0, canvas.width, canvas.height).data, canvas.width, canvas.height, { inversionAttempts: 'dontInvert' })?.data || null;
        }
      } catch { /* keep trying */ }
      if (text && /^ZKG1-[A-Z]+-/.test(text.trim())) { stopScan(); onCode(text.trim()); return; }
    }
    setTimeout(tick, 120);
  };
  tick();
}
