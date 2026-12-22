// Archives refused by the engine's size cap (ARCHIVE_MAX_BYTES, registry/http.js): the byte count from the error, else null.
export function sizeSkip(why) { const m = /archive too large \((?:over )?(\d+)/.exec(String(why ?? '')); return m ? Number(m[1]) : null; }
