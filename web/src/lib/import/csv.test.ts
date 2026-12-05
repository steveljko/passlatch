import { describe, expect, it } from 'vitest';
import { itemsFromCsv, itemsToCsv, parseCsv } from './csv';
import { newItemData } from '../vault/types';

describe('csv import', () => {
  it('parses quotes, commas and newlines inside fields', () => {
    expect(parseCsv('a,b\r\n"x, y","he said ""hi""\nbye"\n')).toEqual([['a', 'b'], ['x, y', 'he said "hi"\nbye']]);
  });
  it('reads a Chrome export', () => {
    const r = itemsFromCsv('name,url,username,password,note\nGitHub,https://github.com/login,octo,pw1,\n,https://www.example.com,me,pw2,hello\n');
    expect(r.items.map((i) => [i.name, i.username, i.password])).toEqual([['GitHub', 'octo', 'pw1'], ['example.com', 'me', 'pw2']]);
    expect(r.items[1]!.notes).toBe('hello');
  });
  it('reads a Bitwarden export with folders and totp', () => {
    const r = itemsFromCsv('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork/Prod,,login,AWS,,,0,https://aws.amazon.com,admin,secret,JBSWY3DPEHPK3PXP\n');
    expect(r.items[0]).toMatchObject({ name: 'AWS', username: 'admin', password: 'secret', totp: 'JBSWY3DPEHPK3PXP', folderPath: ['Work', 'Prod'] });
  });
  it('rejects files without credential columns', () => {
    expect(() => itemsFromCsv('a,b\n1,2\n')).toThrow();
  });
  it('round-trips through export', () => {
    const csv = itemsToCsv([{ data: newItemData({ name: 'A, "B"', password: 'p\nq', tags: ['x', 'y'] }), folder: 'F' }]);
    const back = itemsFromCsv(csv).items[0]!;
    expect(back).toMatchObject({ name: 'A, "B"', password: 'p\nq', tags: ['x', 'y'], folderPath: ['F'] });
  });
});
