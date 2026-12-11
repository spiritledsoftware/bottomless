export const PROD_HOSTNAME = "bottomless.spiritledsoftware.com";
export const PROD_URL = `https://${PROD_HOSTNAME}`;
export const REPO_URL = "https://github.com/spiritledsoftware/bottomless";

export function isProdSite(site: URL | undefined): boolean {
  return site?.hostname === PROD_HOSTNAME;
}
