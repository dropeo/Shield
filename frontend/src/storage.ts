// Browser storage throws when cookies are blocked or the quota is full. A preference is never worth a blank page.
type Store = "localStorage" | "sessionStorage";

export function read(store: Store, key: string): string | null {
  try {
    return window[store].getItem(key);
  } catch {
    return null;
  }
}

export function write(store: Store, key: string, value: string): void {
  try {
    window[store].setItem(key, value);
  } catch {
    /* kept in memory only */
  }
}
