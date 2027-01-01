import type { RouteConfig } from '../config/schema.js';

export interface RouteMatchResult {
  route: RouteConfig;
  methodAllowed: boolean;
  upstreamPath: string;
}

export class Router {
  private sortedRoutes: RouteConfig[] = [];

  constructor(routes: RouteConfig[]) {
    this.reconfigure(routes);
  }

  public reconfigure(routes: RouteConfig[]): void {
    // Longest prefix wins; preserve config order for ties.
    this.sortedRoutes = [...routes].sort((a, b) => b.pathPrefix.length - a.pathPrefix.length);
  }

  public match(pathname: string, query: string, method: string): RouteMatchResult | null {
    const cleanPath = pathname || '/';
    const upperMethod = method.toUpperCase();

    for (const route of this.sortedRoutes) {
      if (!this.prefixMatches(cleanPath, route.pathPrefix)) {
        continue;
      }

      const methodAllowed =
        !route.methods ||
        route.methods.length === 0 ||
        route.methods.some((m) => m.toUpperCase() === upperMethod);

      let forwardedPath = cleanPath;
      if (route.stripPrefix && route.pathPrefix !== '/') {
        const prefix = route.pathPrefix.endsWith('/')
          ? route.pathPrefix.slice(0, -1)
          : route.pathPrefix;
        forwardedPath = cleanPath.slice(prefix.length) || '/';
        if (!forwardedPath.startsWith('/')) {
          forwardedPath = `/${forwardedPath}`;
        }
      }

      const upstreamPath = query ? `${forwardedPath}?${query}` : forwardedPath;
      return { route, methodAllowed, upstreamPath };
    }

    return null;
  }

  private prefixMatches(pathname: string, rawPrefix: string): boolean {
    if (rawPrefix === '/') return true;
    const prefix = rawPrefix.endsWith('/') ? rawPrefix.slice(0, -1) : rawPrefix;
    if (pathname === prefix) return true;
    return pathname.startsWith(`${prefix}/`);
  }
}
