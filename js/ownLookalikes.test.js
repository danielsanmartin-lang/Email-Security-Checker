// @vitest-environment jsdom
import { describe, it, expect, beforeEach } from 'vitest';
import { applyOwnMarks, toggleOwnMark } from './ownLookalikes.js';

const result = (base = 'acme.com') => ({ base, found: [{ domain: 'acme.net', kind: 'mx' }, { domain: 'acme.org', kind: 'mx' }] });
const marked = (r) => applyOwnMarks(r).found.filter(f => f.markedOwn).map(f => f.domain);

describe('dominios parecidos marcados como propios', () => {
    beforeEach(() => localStorage.clear());

    it('la marca se recuerda para ese dominio analizado, y solo para ese', () => {
        toggleOwnMark(applyOwnMarks(result()), 'acme.net');
        expect(marked(result())).toEqual(['acme.net']);
        expect(marked(result('otra.com'))).toEqual([]);
    });

    it('volver a pulsar la quita y no deja rastro', () => {
        const r = applyOwnMarks(result());
        toggleOwnMark(r, 'acme.net');
        toggleOwnMark(r, 'acme.net');
        expect(marked(result())).toEqual([]);
        expect(localStorage.getItem('esc_own_lookalikes')).toBe('{}');
    });

    it('ignora un parecido que no está en el resultado y un almacenamiento corrupto', () => {
        toggleOwnMark(applyOwnMarks(result()), 'evil.example');
        expect(localStorage.getItem('esc_own_lookalikes')).toBeNull();
        for (const bad of ['{no es json', '[]', '{"acme.com":"acme.net"}', 'null']) {
            localStorage.setItem('esc_own_lookalikes', bad);
            expect(marked(result())).toEqual([]);
        }
    });
});
