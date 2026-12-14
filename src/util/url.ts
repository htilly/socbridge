/** `/\/+$/` backtracks quadratically on a long run of slashes, so this walks the string instead. */
export function trimTrailingSlashes(url: string): string {
  let end = url.length;
  while (end > 0 && url[end - 1] === '/') end--;
  return url.slice(0, end);
}
