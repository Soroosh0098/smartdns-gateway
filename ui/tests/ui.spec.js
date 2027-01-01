const {test,expect}=require('@playwright/test');
const admin='e'.repeat(64),activation='a'.repeat(64);
test.beforeEach(async({request})=>{await request.post('/__fixture/reset');});
function detectErrors(page){
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 page.on('console',m=>{if(/Content Security Policy|violates the following|hydration failed|hydration mismatch/i.test(m.text()))errors.push(m.text());});
 return errors;
}
// Simulate observation at the DNS resolver boundary, not the result reported
// by the UI. Chromium may reject reserved *.localhost probe hosts before
// Playwright routes can intercept them. Observe the actual outgoing fetch
// invocation, validate its random hostname and privacy options, and still
// call native fetch so the browser enforces the real CSP.
async function installDNSObservation(page,request){
 await page.exposeFunction('observeFixtureDNS',async probe=>{
  if(!/^[a-f0-9]{32}$/.test(probe.token)||probe.mode!=='no-cors'||probe.credentials!=='omit'||probe.referrerPolicy!=='no-referrer')throw Error('invalid probe request');
  const response=await request.post('/__fixture/mark',{data:{token:probe.token}});
  if(!response.ok())throw Error('unknown probe');
 });
 await page.addInitScript(()=>{
  const nativeFetch=window.fetch.bind(window);
  window.fetch=(input,init)=>{
   const url=typeof input==='string'?new URL(input,location.href):null;
   const suffix='.probe.'+location.hostname;
   if(url?.protocol==='https:'&&url.pathname==='/'&&url.hostname.endsWith(suffix)){
    const token=url.hostname.slice(0,-suffix.length);
    // Keep invoking the real fetch; never synthesize its success.
    window.observeFixtureDNS({token,mode:init?.mode,credentials:init?.credentials,referrerPolicy:init?.referrerPolicy}).catch(e=>console.error('fixture observation failed',e.message));
   }
   return nativeFetch(input,init);
  };
 });
}
async function login(page){
 await page.goto('/admin.html');
 await expect(page).toHaveURL(/\/admin\.html$/);
 await page.locator('#secret').fill(admin);
 await page.getByRole('button',{name:'Connect',exact:true}).click();
 await expect(page.locator('#dashboard')).toBeVisible();
}
test('real portal hydration, positive probe, activation, and language switch',async({page,request})=>{
 const errors=detectErrors(page);
 await installDNSObservation(page,request);
 await request.post('/__fixture/observe');
 await page.goto('/');
 await expect(page.locator('#server-address')).toHaveText('203.0.113.10');
 await expect.poll(async()=> (await (await request.get('/__fixture/probes')).json()).requests,{message:'Browser must initiate a unique DNS probe',timeout:8000}).toBeGreaterThan(0);
 await expect(page.locator('#status')).toHaveText('You’re connected',{timeout:15000});
 await expect(page.locator('#access')).toHaveText('Network access not activated');
 await page.locator('#code').fill(activation);
 await page.getByRole('button',{name:'Activate',exact:true}).click();
 await expect(page.locator('#access')).toHaveText('Access active for this network');
 await expect(page.locator('#code')).toHaveValue('');
 await page.getByRole('button',{name:'Change language'}).click();
 await expect(page.locator('html')).toHaveAttribute('dir','rtl');
 await expect(page.locator('#status')).toHaveText('متصل هستید');
 expect(errors).toEqual([]);
});
test('unobserved probe never shows connected',async({page,request})=>{
 const errors=detectErrors(page);
 await installDNSObservation(page,request);
 await page.goto('/');
 await expect.poll(async()=> (await (await request.get('/__fixture/probes')).json()).requests,{message:'Browser must attempt the probe even without DNS observation',timeout:8000}).toBeGreaterThan(0);
 await expect(page.locator('#status')).toHaveText('Browser DNS not confirmed',{timeout:15000});
 expect(errors).toEqual([]);
});
test('admin device lifecycle, one-time codes, policy stale draft and logout',async({page,request})=>{
 const errors=detectErrors(page);
 await login(page);
 await expect(page.locator('#version')).toHaveText('0.16.0-dev');
 const session=await page.context().cookies();
 const cookie=session.find(x=>x.name==='__Host-smartdns-admin');
 expect(cookie).toBeTruthy();expect(cookie.httpOnly).toBe(true);expect(cookie.secure).toBe(true);expect(cookie.sameSite).toBe('Strict');expect(cookie.value).not.toBe(admin);
 await page.reload();await expect(page.locator('#dashboard')).toBeVisible();
 await expect(page.locator('#signin')).toHaveCount(0);
 await page.locator('#nav-diagnostics').click();
 await expect(page.getByText('HTTP rate limits',{exact:true})).toBeVisible();
 await page.locator('#nav-policies').click();
 await page.locator('#bulk-editor summary').first().click();
 await page.locator('#rule-open').click();await page.locator('#rule-value').fill('new.example.org');await page.locator('#rule-add').click();
 await expect(page.locator('#domainRules')).toHaveValue('example.org\nnew.example.org');
 await page.locator('#rule-search').fill('new.example.org');
 await page.getByRole('button',{name:'Remove from draft',exact:true}).click();await page.locator('#confirm-submit').click();
 await expect(page.locator('#domainRules')).toHaveValue('example.org');
 await page.locator('#rule-search').fill('');
 await page.locator('#nav-devices').click();
 await page.locator('#device-open').click();await page.locator('#deviceId').fill('laptop');
 await page.locator('#deviceSubmit').click();
 await expect(page.locator('#deviceRows')).toContainText('laptop');
 await expect(page.locator('#activationCode')).toHaveText('c'.repeat(64));
 await expect(page.locator('#dohCode')).toHaveText('d'.repeat(64));
 await page.locator('#clearCodes').click();await expect(page.locator('#codeBox')).toHaveCount(0);
 await page.locator('[data-client=laptop][data-action=rotate]').click();await page.locator('#deviceSubmit').click();
 await expect(page.locator('#codeBox')).toBeVisible();
 await page.locator('#clearCodes').click();
 await page.locator('[data-client=laptop][data-action=revoke]').click();await page.locator('#deviceSubmit').click();
 await expect(page.locator('#deviceRows')).not.toContainText('laptop');await expect(page.locator('#codeBox')).toHaveCount(0);
 await page.locator('#nav-policies').click();
 await page.locator('#domainRules').fill('draft.example.org');
 await request.post('/__fixture/advance');
 await page.locator('#refresh').click();
 await expect(page.locator('#domainRules')).toHaveValue('draft.example.org');
 await expect(page.locator('#policySubmit')).toBeDisabled();
 await page.locator('#resetRules').click();await page.locator('#confirm-submit').click();
 await expect(page.locator('#domainRules')).toHaveValue('updated.example.net');
 await page.locator('#domainRules').fill('saved.example.org');
 await page.locator('#policySubmit').click();await page.locator('#confirm-submit').click();
 await expect(page.locator('#manageMessage')).toContainText('Saved.');
 await expect(page.locator('#policySubmit')).toBeEnabled();
 await page.getByRole('button',{name:'Change language'}).click();await expect(page.locator('html')).toHaveAttribute('dir','rtl');
 await expect(page.locator('#domainRules')).toHaveValue('saved.example.org');
 const storage=await page.evaluate(()=>({local:JSON.stringify(localStorage),session:JSON.stringify(sessionStorage),cookies:document.cookie,url:location.href}));
 expect(JSON.stringify(storage)).not.toContain(admin);expect(JSON.stringify(storage)).not.toContain('c'.repeat(64));
 await page.locator('#logout').click();
 await expect(page.locator('#signin')).toBeVisible();await expect(page.locator('#dashboard')).toHaveCount(0);
 await page.reload();await expect(page.locator('#signin')).toBeVisible();await expect(page.locator('#dashboard')).toHaveCount(0);
 expect((await page.context().cookies()).some(x=>x.name==='__Host-smartdns-admin')).toBe(false);
 expect(errors).toEqual([]);
});
test('read-only managed and legacy administration preserve status',async({page,request})=>{
 await request.post('/__fixture/read-only');
 await page.goto('/admin');await expect(page).toHaveURL(/\/admin\.html$/);await login(page);
 await expect(page.locator('#device-open')).toBeDisabled();await expect(page.locator('#policySubmit')).toBeDisabled();
 await page.locator('#logout').click();await request.post('/__fixture/legacy');await login(page);
 await expect(page.locator('#dashboard')).toBeVisible();await expect(page.locator('#management')).toHaveCount(0);
 await page.locator('#nav-devices').click();await expect(page.locator('#operatorHint')).toBeVisible();
});

test('browser DNS not confirmed can independently verify system DNS',async({page,request})=>{
 const errors=detectErrors(page);
 await installDNSObservation(page,request);
 await page.goto('/');
 await expect(page.locator('#status')).toHaveText('Browser DNS not confirmed',{timeout:20000});
 await request.post('/__fixture/observe');
 await page.locator('#system-check').click();
 await expect(page.locator('#system-instructions')).toBeVisible();
 await expect(page.locator('#status')).toHaveText('Waiting for system DNS…');
 const command=await page.locator('#system-instructions pre').textContent();
 const token=/nslookup ([a-f0-9]{32})\.probe\.localhost/.exec(command)?.[1];
 expect(token).toBeTruthy();
 // Observation is synthetic here, matching the separate resolver fixture.
 await request.post('/__fixture/mark',{data:{token}});
 await expect(page.locator('#status')).toHaveText('System DNS confirmed');
 expect(errors).toEqual([]);
});

test('admin approves exact static IP and lease settings, then disables access',async({page})=>{
 const errors=detectErrors(page);
 await login(page);
 await page.locator('#nav-devices').click();await page.locator('[data-client=phone][data-action=access]').click();
 await page.locator('#access-label').fill('Office laptop');await page.locator('#deviceForm details summary').click();
 await page.locator('#access-lease').fill('60');
 await page.locator('#access-static-ip').fill('1.1.1.1');

 await page.locator('#deviceSubmit').click();
 await expect(page.locator('#deviceRows')).toContainText('Office laptop');
 await expect(page.locator('#deviceRows')).toContainText('Static IP');
 await expect(page.locator('#deviceRows')).toContainText('Until revoked');
 await expect(page.locator('#device-modal')).toBeHidden();
 await page.reload();await expect(page.locator('#dashboard')).toBeVisible();
 await page.locator('#nav-devices').click();await page.locator('[data-client=phone][data-action=access]').click();
 await expect(page.locator('#access-static-ip')).toHaveValue('1.1.1.1');
 await expect(page.locator('#access-lease')).toHaveValue('60');
 await page.locator('#access-disabled').check();
 await page.locator('#deviceSubmit').click();
 await expect(page.locator('#deviceRows')).toContainText('Disabled');
 await expect(page.locator('#deviceRows')).not.toContainText('Static IP');
 expect(errors).toEqual([]);
});

test('advanced explicit policies preview draft vs saved and load revision history without applying',async({page})=>{
 const errors=detectErrors(page);
 await login(page);
 await page.locator('#nav-policies').click();
 async function add(type,value){await page.locator('#rule-open').click();await page.locator('#rule-type').selectOption(type);await page.locator('#rule-value').fill(value);await page.locator('#rule-add').click();}
 async function preview(host){await page.locator('#preview-host').fill(host);await page.locator('#preview-submit').click();await expect(page.locator('#preview-result')).toBeVisible();}
 await add('relayHosts','selected.example.com');
 await add('relayHosts','selected.example.ir');
 await add('directSuffixes','.ir');
 await add('denyHosts','blocked.example.ir');
 await preview('selected.example.com');
 await expect(page.locator('#decision-current')).toHaveText('Direct DNS');
 await expect(page.locator('#decision-draft')).toHaveText('Selected TLS relay');
 await preview('selected.example.ir');
 await expect(page.locator('#decision-draft')).toHaveText('Direct DNS');
 await expect(page.locator('#preview-result')).toContainText('Direct suffix');
 await preview('blocked.example.ir');
 await expect(page.locator('#decision-draft')).toHaveText('Deny (DNS refused; relay blocked)');

 await page.locator('#policySubmit').click();await page.locator('#confirm-submit').click();await expect(page.locator('#manageMessage')).toContainText('Saved.');
 await preview('selected.example.com');
 await expect(page.locator('#decision-current')).toHaveText('Selected TLS relay');
 await page.locator('#history-revision').selectOption('1');await page.locator('#history-load').click();await page.locator('#confirm-submit').click();
 await expect(page.getByText('Prior rules loaded as a draft. Preview and save explicitly to apply.').first()).toBeVisible();
 await preview('selected.example.com');
 await expect(page.locator('#decision-current')).toHaveText('Selected TLS relay');
 await expect(page.locator('#decision-draft')).toHaveText('Direct DNS');
 await page.locator('#policySubmit').click();await page.locator('#confirm-submit').click();await expect(page.locator('#manageMessage')).toContainText('Saved.');
 await preview('selected.example.com');
 await expect(page.locator('#decision-current')).toHaveText('Direct DNS');
 expect(errors).toEqual([]);
});

test('focused sections, gateway preview, responsive navigation and preserved policy draft',async({page},testInfo)=>{
 const errors=detectErrors(page);
 await page.setViewportSize({width:1440,height:1000});
 await login(page);
 await page.screenshot({path:testInfo.outputPath('desktop-preview.png'),fullPage:true,animations:'disabled'});
 await page.setViewportSize({width:390,height:844});
 await expect(page.locator('#nav-overview')).toHaveAttribute('aria-current','page');
 await expect(page.locator('#deviceForm')).toBeHidden();
 await expect(page.locator('#policyForm')).toBeHidden();
 await page.locator('#nav-policies').click();
 await expect(page.locator('#policyForm')).toBeVisible();
 await expect(page.locator('#domainRules')).toBeHidden();
 await page.locator('#rule-open').click();await page.locator('#rule-value').fill('draft.example.net');await page.locator('#rule-add').click();
 await page.locator('#nav-gateway').click();
 await expect(page.getByText('dns.example.net',{exact:true})).toBeVisible();
 await expect(page.getByText('Test CA',{exact:true})).toBeVisible();
 await page.locator('#gateway-host').fill('new.example.net');await page.locator('#gateway-preview').click();
 await expect(page.locator('#gateway-preview-result')).toContainText('Preview only');
 await expect(page.locator('#gateway-preview-result')).toContainText('203.0.113.10');
 await page.screenshot({path:testInfo.outputPath('mobile-preview.png'),fullPage:true,animations:'disabled'});
 await page.locator('#gateway-host').fill('example.org');await page.locator('#gateway-preview').click();
 await expect(page.locator('#gateway-preview-result')).toContainText('conflicts');
 await page.locator('#nav-policies').click();
 await page.locator('#rule-search').fill('draft.example.net');await expect(page.getByRole('cell',{name:'draft.example.net'})).toBeVisible();
 await page.getByRole('button',{name:'Change language'}).click();await expect(page.locator('html')).toHaveAttribute('dir','rtl');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth)).toBe(true);
 await page.locator('#nav-audit').click();await expect(page.locator('#auditEntries')).toBeVisible();await expect(page.locator('#policyForm')).toBeHidden();
 await page.reload();await expect(page.locator('#auditEntries')).toBeVisible();await expect(page.locator('#signin')).toHaveCount(0);
 expect(errors).toEqual([]);
});

test('operations separates runtime estimates and offline recovery without exposing credentials',async({page})=>{
 await login(page);
 await page.locator('#nav-operations').click();
 await expect(page.getByText('Go runtime memory',{exact:true})).toBeVisible();
 await expect(page.getByText('10 MiB',{exact:true})).toBeVisible();
 await expect(page.getByText('Encrypted managed-state recovery',{exact:true})).toBeVisible();
 await expect(page.getByText('Recovery never enables an old revoked credential.',{exact:false})).toBeVisible();
 await expect(page.locator('#policyForm')).toBeHidden();
 await page.locator('#nav-diagnostics').click();await expect(page.locator('#diagnostics-metrics')).toBeVisible();await expect(page.getByRole('heading',{name:'Resolver performance',exact:true})).toBeVisible();await expect(page.getByText('≤ 10 ms',{exact:true})).toBeVisible();await expect(page.getByText('1.1.1.1:853',{exact:true})).toBeVisible();await page.locator('#live-sampling').click();await expect(page.locator('#live-sampling')).toHaveAttribute('aria-pressed','true');await page.locator('#live-sampling').click();await expect(page.locator('#live-sampling')).toHaveAttribute('aria-pressed','false');
});

test('client onboarding QR, platform radios and read-only device status',async({page,request})=>{
 await page.goto('/');
 await expect(page.getByAltText('QR code for the public gateway portal')).toBeVisible();
 await expect(page.locator('link[rel="icon"]')).toHaveAttribute('href','/api/favicon.svg');
 await page.locator('input[name=platform][value=windows]').check();
 await expect(page.getByText('Use the active adapter.',{exact:false})).toBeVisible();
 await page.getByRole('radio',{name:'Check access only'}).check();
 await page.locator('#code').fill(activation);
 await page.getByRole('button',{name:'Check access only',exact:true}).click();
 await expect(page.locator('#client-profile')).toContainText('Example phone');
 await expect(page.locator('#client-profile')).toContainText('Inactive here');
 expect((await (await request.get('/api/access')).json()).active).toBe(false);
 await expect(page.locator('#code')).toHaveValue('');
});

test('native modals, searchable device table and multiselect policy filter',async({page},testInfo)=>{
 await page.setViewportSize({width:1440,height:1000});
 await page.goto('/admin.html');await expect(page.locator('#signin')).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('login-preview.png'),fullPage:true,animations:'disabled'});
 await login(page);await page.locator('#nav-devices').click();
 await page.locator('#device-search').fill('nonexistent');await expect(page.locator('#deviceRows')).toContainText('No matching devices');
 await page.locator('#device-search').fill('');
 await page.locator('#device-open').click();await expect(page.locator('#device-modal')).toBeVisible();
 await page.keyboard.press('Escape');await expect(page.locator('#device-modal')).toBeHidden();
 await page.locator('#nav-policies').click();await page.locator('#rule-open').click();await expect(page.locator('#rule-modal')).toBeVisible();
 await page.locator('#rule-type').selectOption('denyHosts');await page.locator('#rule-value').fill('blocked.example.net');await page.locator('#rule-add').click();
 await expect(page.locator('#rule-modal')).toBeHidden();
 await page.locator('#rule-filter summary').click();await page.locator('#rule-filter input').first().check();
 await expect(page.getByRole('cell',{name:'blocked.example.net'})).toBeHidden();
 await page.locator('#rule-filter input').last().check();
 await page.locator('#rule-filter summary').click();
 await page.screenshot({path:testInfo.outputPath('policy-preview.png'),fullPage:true,animations:'disabled'});
 await page.getByRole('button',{name:'Change theme'}).click();await expect(page.locator('html')).toHaveAttribute('data-theme','light');
});

test('client subscription, renewal, sharing and private QR page',async({page,context,request})=>{
 const errors=detectErrors(page);
 await login(page);await page.locator('#nav-devices').click();
 await page.locator('#device-open').click();await page.locator('#deviceId').fill('tablet');
 await page.locator('#access-label').fill('Subscriber');await page.locator('input[name=expiry-mode][value=days]').check();
 await page.locator('#client-duration').fill('30');await page.locator('#deviceSubmit').click();
 await expect(page.locator('#share-modal')).toBeVisible();await expect(page.locator('#activationCode')).toHaveText('c'.repeat(64));
 await expect(page.getByRole('img',{name:'Personal client QR'})).toBeVisible();
 const download=page.waitForEvent('download');await page.getByRole('button',{name:'Download PNG'}).click();expect((await download).suggestedFilename()).toBe('smartdns-client-qr.png');
 await page.getByRole('radio',{name:'Telegram Markdown'}).check();
 await context.grantPermissions(['clipboard-read','clipboard-write']);await page.getByRole('button',{name:'Copy all',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>navigator.clipboard.readText())).toContain('Activation: `'+('c'.repeat(64))+'`');
 await page.locator('#clearCodes').click();await page.locator('[data-client=tablet][data-action=renew]').click();await page.locator('#client-duration').fill('30');await page.locator('#deviceSubmit').click();
 await expect(page.locator('#device-modal')).toBeHidden();
 await page.reload();await expect(page.locator('#dashboard')).toBeVisible();await page.locator('#nav-devices').click();await page.locator('[data-client=tablet][data-action=share]').click();await expect(page.locator('#activationCode')).toHaveText('c'.repeat(64));
 const client=await context.newPage();await client.goto('/#client='+('c'.repeat(64)));await expect(client.locator('#personal-client')).toContainText('Subscriber');expect(new URL(client.url()).hash).toBe('');
 await expect(client.locator('#dohCode')).toHaveText('d'.repeat(64));expect((await (await request.get('/api/access')).json()).active).toBe(false);
 await client.close();await page.locator('#clearCodes').click();await page.locator('[data-client=tablet][data-action=revoke]').click();await page.keyboard.press('Escape');await expect(page.locator('#deviceRows')).toContainText('tablet');
 expect(errors).toEqual([]);
});

test('legacy client credentials can be imported without rotation',async({page})=>{
 await login(page);await page.locator('#nav-devices').click();await page.locator('[data-client=phone][data-action=share]').click();
 await expect(page.locator('#import-client-codes')).toBeVisible();
 await page.locator('#import-activation').fill(activation);await page.locator('#import-doh').fill('b'.repeat(64));await page.locator('#import-client-codes button').click();
 await expect(page.locator('#activationCode')).toHaveText(activation);await expect(page.locator('#dohCode')).toHaveText('b'.repeat(64));
});

test('optional adblock settings, domain preview and exceptions',async({page,context})=>{
 const errors=detectErrors(page);
 await login(page);await page.locator('#nav-adblock').click();
 await expect(page.locator('#adblock-state')).toHaveText('Disabled');
 await page.locator('#adblock-edit').click();await page.locator('#adblock-on').check();await page.keyboard.press('Escape');
 await expect(page.locator('#adblock-state')).toHaveText('Disabled');
 await page.locator('#adblock-edit').click();await page.locator('#adblock-on').check();await page.locator('#adblock-save').click();
 await expect(page.locator('#adblock-modal')).toBeHidden();await expect(page.locator('#adblock-state')).toHaveText('Enabled');
 await page.locator('#adblock-host').fill('ads.example.net');await page.locator('#adblock-preview').click();
 await expect(page.locator('#adblock-result')).toContainText('Would block through DNS ad filtering');
 await page.locator('#adblock-edit').click();await page.locator('#adblock-exceptions').fill('ads.example.net');await page.locator('#adblock-save').click();
 await page.locator('#adblock-preview').click();await expect(page.locator('#adblock-result')).toContainText('Not blocked by the ad filter');
 await page.reload();await expect(page.locator('#adblock-state')).toHaveText('Enabled');
 const portal=await context.newPage();await portal.goto('/');await expect(portal.locator('#portal-adblock')).toHaveText('DNS ad filtering enabled');await portal.close();
 expect(errors).toEqual([]);
});
test('expanded device guides are searchable with verification and restore instructions', async({page})=>{
 await page.goto('/');await page.locator('#guide-search').fill('PlayStation');
 await page.locator('input[name=platform][value=playstation]').check();
 await expect(page.getByText('Test Internet Connection',{exact:false}).first()).toBeVisible();
 await expect(page.getByRole('heading',{name:'Restore your previous settings'})).toBeVisible();
 await page.locator('#guide-search').fill('TD-LTE');await page.locator('input[name=platform][value=tdlte]').check();
 await expect(page.getByText('Carrier NAT and changing public IPs',{exact:false})).toBeVisible();
 await page.locator('#guide-search').fill('iPhone');await page.locator('input[name=platform][value=iphone]').check();await expect(page.getByText('It does not configure cellular DNS.',{exact:false})).toBeVisible();
});

test('dashboard gateway configuration is submitted and verified through real controls',async({page,request})=>{
 await request.post('/__fixture/dashboard');await login(page);await page.locator('#nav-gateway').click();
 await page.locator('#gateway-edit').click();await page.locator('#ctrl-cache').fill('512');await page.locator('#ctrl-lease').fill('3600');
 await page.locator('#gateway-apply').click();await expect(page.locator('#gateway-edit-modal')).toBeHidden();await expect(page.locator('#gateway-controls')).toContainText('512');await expect(page.locator('#gateway-controls #gateway-controller-result')).toContainText('Verified');
});
test('dashboard backup settings, manual backup and routing restore are actionable',async({page,request})=>{
 await request.post('/__fixture/dashboard');await login(page);await page.locator('#nav-operations').click();
 await page.locator('#backup-settings').click();await page.locator('#schedule-hours').fill('12');await page.locator('#ops-confirm').click();await expect(page.locator('#operations-modal')).toBeHidden();
 await page.locator('#backup-now').click();await page.locator('#ops-confirm').click();await expect(page.locator('#backup-rows')).toContainText('#1');
 await page.locator('[data-backup-action=restore]').click();await page.locator('#ops-confirm').click();await expect(page.locator('#restore-candidate')).toBeVisible();
 await page.locator('#restore-apply').click();await page.locator('#ops-confirm').click();await expect(page.locator('#operations-modal')).toBeHidden();await expect(page.locator('.toast').getByText('Routing restored successfully; current client credentials preserved.',{exact:true})).toBeVisible();
 await page.locator('#ops-cache-clear').click();await page.locator('#ops-confirm').click();await expect(page.locator('.toast').getByText('Cache entries cleared: 3',{exact:true})).toBeVisible();
});

test('whole-host bundle creation and verification use the private backup worker',async({page,request})=>{
 await request.post('/__fixture/dashboard');await login(page);await page.locator('#nav-operations').click();
 await page.locator('#backup-host').click();await expect(page.locator('#operations-modal')).toContainText('Existing managed backups are not removed');await page.locator('#ops-confirm').click();
 await expect(page.locator('#host-bundle-info')).toContainText('10 KiB');
 await expect(page.locator('a[href="/api/admin/dashboard/host-download"]')).toBeVisible();
 await page.getByRole('button',{name:'Verify host bundle',exact:true}).click();await page.locator('#ops-confirm').click();await expect(page.locator('#operations-modal')).toBeHidden();
});

test('authenticated update discovery distinguishes metadata from verified rollout',async({page})=>{
 await login(page);await page.locator('#nav-operations').click();
 await page.locator('#check-releases').click();
 await expect(page.locator('#release-check')).toContainText('v1.0.0-rc.1');
 await expect(page.locator('#release-check')).toContainText('Newer version');
 await expect(page.locator('#release-check')).toContainText('Published release metadata is not artifact verification');
});

test('setup checklist links to actual controls and operation audit is bilingual',async({page,request})=>{
 await request.post('/__fixture/dashboard');await login(page);
 await page.getByRole('button',{name:'Show checklist',exact:true}).click();
 await expect(page.locator('#setup-steps')).toContainText('Test on a real device');
 await page.locator('#setup-steps').getByRole('button',{name:/gateway/i}).click();
 await expect(page.locator('#gateway-edit')).toBeVisible();
 await page.locator('#nav-audit').click();await expect(page.locator('#operation-audit')).toContainText('Create host bundle');
 await page.getByRole('button',{name:'Change language'}).click();await expect(page.locator('html')).toHaveAttribute('dir','rtl');await expect(page.locator('#operation-audit')).toContainText('ساخت بسته سرور');
});
test('revoke all sessions requires modal confirmation and returns to login',async({page})=>{
 await login(page);await page.locator('#nav-operations').click();await page.locator('#revoke-all-sessions').click();
 await expect(page.locator('#session-revoke-modal')).toBeVisible();await page.locator('#session-revoke-confirm').click();await expect(page.locator('#signin')).toBeVisible();
});
