// Works around an upstream packaging bug in libsodium-wrappers-sumo 0.7.x: its ESM build imports
// ./libsodium-sumo.mjs, which ships in the separate libsodium-sumo package instead. Runs on install.
import { copyFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const nm = fileURLToPath(new URL('./node_modules/', import.meta.url));
const from = nm + 'libsodium-sumo/dist/modules-sumo-esm/libsodium-sumo.mjs';
const to = nm + 'libsodium-wrappers-sumo/dist/modules-sumo-esm/libsodium-sumo.mjs';
if (!existsSync(to) && existsSync(from)) { copyFileSync(from, to); console.log('libsodium ESM fix applied'); }
