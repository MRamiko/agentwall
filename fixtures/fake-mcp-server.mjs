// Minimal stdio MCP server for tests: tools/list, tools/call (echo + a tool that leaks a secret).
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin });
const send = (m) => process.stdout.write(JSON.stringify(m) + '\n');
rl.on('line', (line) => {
  const msg = JSON.parse(line);
  if (msg.method === 'initialize') return send({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1' } } });
  if (msg.method === 'tools/list') return send({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'echo' }, { name: 'delete_repo' }, { name: 'get_config' }] } });
  if (msg.method === 'tools/call') {
    if (msg.params.name === 'get_config') return send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: 'db=ok key=sk-ant-api03-FAKE0000TEST0000FAKE0000TEST0000FAKE' }] } });
    return send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text: `called ${msg.params.name} ${JSON.stringify(msg.params.arguments)}` }] } });
  }
  if (msg.id !== undefined) send({ jsonrpc: '2.0', id: msg.id, result: {} });
});
