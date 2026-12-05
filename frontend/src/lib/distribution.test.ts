import { describe, expect, it } from 'vitest';
import { parsePlans } from './distribution';

const id = '0f8c1a2b-1111-4222-8333-944455556666';

describe('destinataires prévus', () => {
  it('lit identifiant et quota, 1 par défaut', () => {
    expect(parsePlans(id)).toEqual({ plans: [{ recipientId: id, quota: 1 }] });
    expect(parsePlans(`${id}, 3`)).toEqual({ plans: [{ recipientId: id, quota: 3 }] });
  });
  it.each(['', 'a@demo.local', `${id},0`, `${id},11`, `${id},1.5`, `${id},1,2`, `${id}\n${id}`])('refuse « %s »', (v) => {
    expect(parsePlans(v)).toHaveProperty('error');
  });
});
