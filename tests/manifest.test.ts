import { expect, test } from 'bun:test';

test('the catalog entry matches the serialized package manifest', async () => {
 const { manifest } = await import('@absolutejs/esign/manifest');
 expect(manifest.identity.name).toBe('@absolutejs/esign');
 expect(manifest.contract).toBe(2);
 expect(manifest).toEqual(await Bun.file(new URL('../manifest.json', import.meta.url)).json());
});
