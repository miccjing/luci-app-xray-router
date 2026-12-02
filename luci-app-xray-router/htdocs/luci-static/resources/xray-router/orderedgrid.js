'use strict';
'require form';
'require baseclass';

const Section = form.GridSection.extend({
    defaultId() {
        return this.cfgsections().slice().reverse().find(id => this.map.data.get('xray-router', id, 'match_all') === '1');
    },
    handleRemove(id, ev) {
        if (id !== this.defaultId()) return this.super('handleRemove', [id, ev]);
    },
    renderMoreOptionsModal(id) {
        const last = this.defaultId();
        if (last && this.map.addedSection === id)
            this.map.data.move('xray-router', id, last, false);
        return this.super('renderMoreOptionsModal', [id]);
    },
    addModalOptions(section, id) {
        if (id === this.defaultId() && this.matchFields)
            section.children = section.children.filter(option => !this.matchFields.includes(option.option));
    },
    handleSort() {},
    renderContents(sections, nodes) {
        const root = this.super('renderContents', [sections, nodes]);
        const headers = root.querySelectorAll('thead tr');
        if (this.hideColumnDescriptions)
            Array.from(headers).slice(1).forEach(row => row.remove());
        for (const row of root.querySelectorAll('thead tr'))
            row.prepend(E('th', {class: 'th', scope: 'col'}, _('排序')));
        for (const row of root.querySelectorAll('tbody tr')) {
            const handle = row.querySelector('.drag-handle');
            if (row.dataset.sid === this.defaultId()) {
                handle?.remove();
                row.querySelector('.cbi-button-remove')?.remove();
                row.prepend(E('td', {class:'td'}));
                root.addEventListener('drop', () => row.classList.remove('drag-over-below'), true);
                root.addEventListener('touchend', () => {
                    if (row.classList.contains('drag-over-below'))
                        row.classList.replace('drag-over-below', 'drag-over-above');
                }, true);
            } else if (handle) row.prepend(E('td', {class: 'td nowrap', style: 'width:1%'}, handle));
        }
        return root;
    }
});
return baseclass.extend({ Section });
