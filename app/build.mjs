import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
const r = await build({ entryPoints: ['src/app.js'], bundle: true, format: 'iife', minify: true, write: false,
  loader: { '.b64': 'text' }, conditions: ['require'], mainFields: ['browser', 'main'],
  alias: { 'libsodium-wrappers-sumo': './node_modules/libsodium-wrappers-sumo/dist/modules-sumo/libsodium-wrappers.js', 'libsodium-sumo': './node_modules/libsodium-sumo/dist/modules-sumo/libsodium-sumo.js' },
  external: ['fs', 'path', 'crypto', 'url', 'stream'], target: ['es2020'], platform: 'browser', logLevel: 'warning' });
let js = r.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
const html = readFileSync('src/index.src.html', 'utf8').replace('/*APP*/', () => js);
mkdirSync('dist', { recursive: true });
writeFileSync('dist/index.html', html);
console.log('dist/index.html', (html.length / 1024).toFixed(0) + ' KB');
