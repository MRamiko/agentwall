#!/usr/bin/env node
import { main } from '../dist/cli.js';

main().then((code) => { if (typeof code === 'number') process.exitCode = code; }, (e) => { console.error(`agentwall: ${e.message}`); process.exitCode = 1; });
