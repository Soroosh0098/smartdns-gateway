/** Browser-only static export; no Next.js or Node runtime is deployed. */
const config = {
  output: 'export',
  reactStrictMode: true,
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  images: { unoptimized: true },
};
export default config;
