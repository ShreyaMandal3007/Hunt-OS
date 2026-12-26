#![no_main]
use hunt_host_audit::huntdoc::{
    authorize_macro_for_owner, HuntCapSummary, HuntDocViewport, HuntDocument, HuntNodeKind,
};
use hunt_host_audit::text_cell::TextCellSurface;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(mut doc) = HuntDocument::parse_bytes(data) {
        let mut fmt_buf = [0u8; 16384];
        if let Ok(formatted) = doc.format(&mut fmt_buf) {
            if let Ok(doc2) = HuntDocument::parse(formatted) {
                assert!(doc.structural_eq(&doc2), "HuntDoc round-trip AST mismatch");
            }
        }

        let b0 = data.first().copied().unwrap_or(40) as usize;
        let b1 = data.get(1).copied().unwrap_or(10) as usize;
        let mut surf = TextCellSurface::new();
        let vp = HuntDocViewport::new(b0 % 80, 3 + (b1 % 50), (b0 % 80).max(1), (b1 % 40).max(1), b0, (b1 & 1) != 0);
        let st = doc.render_to_cells(&mut surf, &vp);

        if st.widget_count > 0 {
            let idx = st.widgets[b0 % st.widget_count].node_idx;
            let _ = doc.activate_widget(idx);
            let _ = doc.render_to_cells(&mut surf, &vp);
        }

        let owner = HuntCapSummary {
            endpoint_rights: data.get(2).copied().unwrap_or(0),
            file_rights: data.get(3).copied().unwrap_or(0),
            network_rights: data.get(4).copied().unwrap_or(0),
            ioport_rights: data.get(5).copied().unwrap_or(0),
            tcb_rights: data.get(6).copied().unwrap_or(0),
            active_slots: 1,
        };
        for i in 0..doc.node_count as usize {
            if let HuntNodeKind::RunMacro { cmd, .. } = doc.nodes[i].kind {
                let _ = authorize_macro_for_owner(&owner, doc.span_str(cmd));
            }
        }
    }
});
