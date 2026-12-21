// This worker and its Go heap belong to exactly one tab. All console requests
// are dispatched synchronously inside the worker, including audit exports.
importScripts('./wasm_exec.js');

let writes = [];
let triggers = 0;

self.demoReady = dispatch => {
  self.onmessage = ({ data }) => {
    const { id, method, path } = data;
    if (method === 'POST') {
      const now = performance.now();
      writes = writes.filter(t => now - t < 1000);
      if (writes.length >= 12) {
        self.postMessage({ id, status: 429, body: '{"error":"Please wait a second and try again."}' });
        return;
      }
      writes.push(now);
      if (path === '/api/v1/demo/trigger' && ++triggers > 100) {
        self.postMessage({ id, status: 429, body: '{"error":"Reset the demo to start a new set of scenarios."}' });
        return;
      }
    }
    const result = dispatch(data);
    if (path === '/api/v1/demo/reset' && result.status === 200) triggers = 0;
    self.postMessage({ id, ...result });
  };
  self.postMessage({ ready: true });
};

async function start() {
  const response = await fetch('./engine.wasm.gz', { credentials: 'omit' });
  if (!response.ok || !response.body) throw new Error('Engine download failed');
  const total = Number(response.headers.get('content-length'));
  let loaded = 0;
  let last = -1;
  const stream = response.body.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      loaded += chunk.length;
      const percent = total ? Math.min(99, Math.floor(100 * loaded / total)) : 0;
      if (percent > last) self.postMessage({ percent });
      last = percent;
      controller.enqueue(chunk);
    },
  }));
  // Some static hosts send Content-Encoding: gzip and the browser already
  // decompresses the body. Check the magic bytes before inflating it.
  const bytes = new Uint8Array(await new Response(stream).arrayBuffer());
  self.postMessage({ percent: 100 });
  const wasm = bytes[0] === 0x1f && bytes[1] === 0x8b
    ? new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))
    : bytes;
  const go = new Go();
  const { instance } = await WebAssembly.instantiateStreaming(
    new Response(wasm, { headers: { 'Content-Type': 'application/wasm' } }), go.importObject,
  );
  await go.run(instance);
  throw new Error('Engine stopped');
}

start().catch(() => self.postMessage({ failed: true }));
