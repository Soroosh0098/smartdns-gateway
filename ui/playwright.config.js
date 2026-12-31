const {defineConfig}=require('@playwright/test');
module.exports=defineConfig({
  testDir:'./tests',
  fullyParallel:false,
  workers:1,
  timeout:30000,
  use:{baseURL:process.env.SMARTDNS_BROWSER_BASE_URL || 'http://localhost:32119',browserName:'chromium',headless:true,ignoreHTTPSErrors:true},
  webServer:{command:'node tests/fixture.mjs',url:'http://localhost:32119/',reuseExistingServer:false,timeout:15000},
});
