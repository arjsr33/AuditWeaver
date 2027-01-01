import {observer} from '../../observer.mjs';
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export async function GET(request) {
  try { return await observer.handle(request); }
  finally { await observer.flush(); }
}
