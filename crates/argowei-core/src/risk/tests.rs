use super::*;
use crate::oui::OuiTable;
use crate::scan_diff::{diff, PortCoverage, PortObservation, ScanSide};
use crate::scan_profile::ScanProfile;
use Signal::*;

fn compare(earlier: &[u16], later: &[u16], target: &str) -> ScanDiff {
    let ports = |numbers: &[u16]| {
        numbers
            .iter()
            .map(|&port| PortObservation {
                protocol: "tcp".into(),
                port,
                state: "open".into(),
                service: None,
                product: None,
                version: None,
            })
            .collect::<Vec<_>>()
    };
    let mut quick = PortCoverage::default();
    quick.add_services("tcp", "22,80").unwrap();
    diff(
        &ScanSide {
            profile: ScanProfile::Quick,
            target: "192.0.2.1",
            coverage: &quick,
            ports: &ports(earlier),
        },
        &ScanSide {
            profile: ScanProfile::Full,
            target,
            coverage: &PortCoverage::all("tcp"),
            ports: &ports(later),
        },
    )
}

#[test]
fn current_signals_have_stable_signed_explanations() {
    let table = OuiTable::parse("001122\tExample\n");
    let known = Some(table.lookup("00:11:22:33:44:55"));
    let unknown = Some(table.lookup("00:11:33:33:44:55"));
    let local = Some(table.lookup("02:11:22:33:44:55"));
    let cases = [
        (
            TrustLevel::Unknown,
            unknown,
            35,
            vec![(UnknownDevice, 20), (UnknownVendor, 15)],
            vec![],
        ),
        (
            TrustLevel::Unknown,
            known,
            20,
            vec![(UnknownDevice, 20)],
            vec![],
        ),
        (
            TrustLevel::Normal,
            unknown,
            15,
            vec![(UnknownVendor, 15)],
            vec![],
        ),
        (TrustLevel::Normal, known, 0, vec![], vec![]),
        (
            TrustLevel::Restricted,
            local,
            0,
            vec![],
            vec![Gap::LocalAddress],
        ),
        (
            TrustLevel::Suspicious,
            None,
            0,
            vec![],
            vec![Gap::NoVendorLookup],
        ),
        (
            TrustLevel::Trusted,
            unknown,
            0,
            vec![(UnknownVendor, 15), (ManuallyTrusted, -20)],
            vec![],
        ),
    ];
    for (trust, mac, expected, reasons, mut gaps) in cases {
        let assessment = score(trust, mac, None, Weights::default());
        assert_eq!(assessment.score, expected, "{trust:?}");
        let contributions: Vec<_> = reasons
            .into_iter()
            .map(|(signal, points)| Contribution { signal, points })
            .collect();
        assert_eq!(assessment.contributions, contributions, "{trust:?}");
        gaps.push(Gap::NoScanComparison);
        assert_eq!(assessment.gaps, gaps, "{trust:?}");
    }
}

#[test]
fn only_comparable_openings_count_once_and_replacement_clears_the_signal() {
    let neutral = |comparison| score(TrustLevel::Normal, None, comparison, Weights::default());
    let target = "192.0.2.1";
    let cases = [
        (compare(&[], &[22, 80], target), 20, None),
        (
            compare(&[22], &[22, 80, 443], target),
            20,
            Some(Gap::UncomparedPorts),
        ),
        (compare(&[], &[443], target), 0, Some(Gap::UncomparedPorts)),
        (
            compare(&[], &[22], "192.0.2.2"),
            0,
            Some(Gap::TargetChanged),
        ),
        (compare(&[22], &[22], target), 0, None),
        (compare(&[22], &[], target), 0, None),
    ];
    for (change, expected, gap) in &cases {
        let result = neutral(Some(change));
        assert_eq!(result.score, *expected);
        let mut gaps = vec![Gap::NoVendorLookup];
        gaps.extend(*gap);
        assert_eq!(result.gaps, gaps);
        assert_eq!(result.contributions.len(), usize::from(*expected > 0));
        if *expected > 0 {
            assert_eq!(result.contributions[0].signal, NewOpenPort);
        }
    }
    assert!(neutral(None).contributions.is_empty());
}

#[test]
fn current_evidence_replaces_prior_points_instead_of_accumulating() {
    let opening = compare(&[], &[22, 80], "192.0.2.1");
    let table = OuiTable::parse("001122\tExample\n");
    let unknown = Some(table.lookup("00:11:33:33:44:55"));
    let assess = |trust, change| score(trust, unknown, change, Weights::default());
    let first = assess(TrustLevel::Unknown, Some(&opening));
    assert_eq!(first.score, 55);
    assert_eq!(first.contributions.len(), 3);
    assert_eq!(first, assess(TrustLevel::Unknown, Some(&opening)));
    assert_eq!(assess(TrustLevel::Trusted, Some(&opening)).score, 15);
    assert_eq!(assess(TrustLevel::Trusted, None).score, 0);
}

#[test]
fn custom_weights_are_summed_before_clamping_and_zero_disables_a_signal() {
    let opened = compare(&[], &[22], "192.0.2.1");
    let weights = Weights {
        unknown_device: 255,
        unknown_vendor: 0,
        new_open_port: 150,
        trusted_discount: 90,
    };
    let assess = |trust| score(trust, Some(MacInfo::default()), Some(&opened), weights);
    assert_eq!(assess(TrustLevel::Unknown).score, 100);
    let trusted = assess(TrustLevel::Trusted);
    assert_eq!(trusted.score, 60);
    assert_eq!(
        trusted.contributions,
        [
            Contribution {
                signal: NewOpenPort,
                points: 150
            },
            Contribution {
                signal: ManuallyTrusted,
                points: -90
            },
        ]
    );
}
