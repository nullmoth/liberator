const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const elements = new Map();
const sent = [];
function element(id) {
  if (!elements.has(id)) elements.set(id, { hidden: false, disabled: false, value: '', textContent: '', innerHTML: '', options: [], classList: { toggle() {} }, dataset: {}, insertAdjacentHTML() {}, querySelectorAll() { return [] } });
  return elements.get(id);
}
const sandbox = {document: {getElementById: element, querySelectorAll() {return []}}, window: {webkit: {messageHandlers: {nm: {postMessage(m) {sent.push(m)}}}}}, confirm: () => true, setTimeout};
// the verdict words live in the page (data- attributes on #verdict) and the script reads them once at load
const page=fs.readFileSync(__dirname+'/../Resources/index.html','utf8');
const vtag=page.match(/<div id="verdict"[^>]*>/)[0];
const vds=element('verdict').dataset;
for (const [, k, v] of vtag.matchAll(/data-([a-z0-9-]+)="([^"]*)"/g)) vds[k.replace(/-([a-z0-9])/g, (_, c) => c.toUpperCase())] = v;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(__dirname + '/../Resources/app.js', 'utf8'), sandbox);
const event = (event, data) => sandbox.window.NM.on({event, data});
event('upd', {state:'checked', newer:true, latest:'1.0.9', installed:'1.0.8'});
assert.equal(element('upddrv').disabled,false);
event('dl', {state:'start'});
for (const name of ['updchk','upddrv']) assert.equal(element(name).disabled,true);   // Liberator's page has no separate Download button
event('dl', {state:'error', why:'network failed'});
for (const name of ['updchk','upddrv']) assert.equal(element(name).disabled,false);   // Liberator's page has no separate Download button
event('dl', {state:'start'});
event('dl', {state:'done',path:'/tmp/driver.tar.gz'});
assert.equal(element('updchk').disabled,false);
assert.equal(sent.at(-1).act,'scan');
event('upd', {state:'checked', newer:false, latest:'1.0.8', installed:'1.0.8'});
assert.equal(element('upddrv').hidden,true);
assert.equal(element('upddrv').disabled,true);
console.log('Update download failure, retry, completion and version controls passed.');

const machine = (major, extra) => Object.assign({version:'1.1', macos:String(major), major, arch:'x86_64', translated:false,
  gpus:[{vendor:'10DE', name:'NVIDIA RTX 5060', supported:true, tested:true}],
  kexts:4, metal:['NVIDIA RTX 5060'], opencore:'1.0.6', files:true,
  packages:[{ok:'yes',path:'/tmp/driver.tar.gz'}]}, extra || {});
const V = vds, says = (t) => element('verdict').innerHTML.includes(t);
assert(V.ready && V.on27 && V.off27 && V.otherOs && V.driverHere, 'the page carries every verdict word');
// a starting system (15 or 26) is told it can make the move; the driver there is the other app's
event('scan',machine(15));
assert(says(V.ready) && !says(V.driverHere));
event('scan',machine(26,{kexts:0, metal:[], files:false}));
assert(says(V.ready) && says(V.driverHere));
// on macOS 27 the verdict is the driver's state
event('scan',machine(27));
assert(says(V.on27));
event('scan',machine(27,{kexts:0, metal:[], files:false}));
assert(says(V.off27));
// any other macOS is refused with its version
event('scan',machine(14));
assert(says("can't be used here") && says(V.otherOs) && says('14'));
console.log('The verdict says what Liberator does on 15, 26, 27 and any other macOS, in the page\'s own words.');
// A laptop whose NVIDIA chip is off before macOS starts is told where it was switched off; a boot-arg that hides the
// card is named instead, and -wegnoigpu (which hides the processor graphics) is not blamed for it.
const bare = (extra) => machine(27, Object.assign({gpus:[], kexts:0, metal:[], files:false, hwModel:'MacBookPro16,2', gpuHiding:[], hiddenNvidia:[]}, extra));
event('scan',bare({}));
assert(says('No NVIDIA card was found') && says('BIOS graphics mode'));
event('scan',bare({gpuHiding:['-wegnoegpu']}));
assert(says('-wegnoegpu') && !says('BIOS graphics mode'));
event('scan',bare({gpuHiding:['-wegnoigpu']}));
assert(!says('which hides discrete GPUs') && says('No NVIDIA card was found'));
event('scan',bare({hiddenNvidia:['RTX 4060 Laptop']}));
assert(says('RTX 4060 Laptop') && says('disable-gpu'));
console.log('A machine with no visible NVIDIA card is told why, and hiding boot-args keep their own advice.');
