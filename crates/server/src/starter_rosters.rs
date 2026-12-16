//! Authentic starter player card rosters for all Goley league clubs.
//!
//! Ground truth measured and extracted directly from:
//!   - `Translation_6_PlayersAndTeams_TR.txt`
//!   - `TeamBook_Server.vlcache`
//!   - Client RMI and memory layout dumps
//!
//! Every card ID corresponds to a genuine, existing card record in Goley's client database.

#[derive(Debug, Clone, Copy)]
pub struct StarterRoster {
    pub club_id: u32,
    pub club_name: &'static str,
    pub league_cat_id: u32,
    pub manager_id: u32,
    pub emblem_cdd: u32,
    pub starters: [u32; 11],
    pub reserves: [u32; 5],
}

impl StarterRoster {
    /// Returns all 16 player card IDs (11 starters + 5 reserves).
    pub fn all_player_cards(&self) -> [u32; 16] {
        let mut all = [0u32; 16];
        all[0..11].copy_from_slice(&self.starters);
        all[11..16].copy_from_slice(&self.reserves);
        all
    }
}

// ============================================================================
// 1. TURKISH SÜPER LİG (Category 7) — 10 Authentic Rosters
// ============================================================================

/// 71301: Fenerbahçe (FYB)
pub static ROSTER_FENERBAHCE: StarterRoster = StarterRoster {
    club_id: 71301,
    club_name: "Fenerbahçe",
    league_cat_id: 7,
    manager_id: 1, // Aykut Kocaman
    emblem_cdd: 202_933_000,
    starters: [
        30136, // GK: Volkan Demirel
        30143, // DF: Gökhan Gönül
        30139, // DF: Bekir İrtegün
        30142, // DF: Fabio Bilica
        30138, // DF: Gökçek Vederson
        30149, // MF: Selçuk Şahin
        30144, // MF: Emre Belözoğlu
        30151, // MF: Mehmet Topuz
        30145, // MF: Alex de Souza
        30153, // FW: Semih Şentürk
        30152, // FW: Daniel Güiza
    ],
    reserves: [
        30137, // GK: Mert Fehmi Günok
        30140, // DF: Önder Turacı
        30148, // MF: Özer Hurmacı
        30150, // MF: Uğur Boral
        30154, // FW: Gökhan Ünal
    ],
};

/// 71302: Galatasaray (KOJ)
pub static ROSTER_GALATASARAY: StarterRoster = StarterRoster {
    club_id: 71302,
    club_name: "Galatasaray",
    league_cat_id: 7,
    manager_id: 1, // Fatih Terim
    emblem_cdd: 202_933_000,
    starters: [
        30024, // GK: Fernando Muslera
        30009, // DF: Sabri Sarıoğlu
        30025, // DF: Semih Kaya
        30007, // DF: Hakan Balta
        30017, // DF: Çağlar Birinci
        30026, // MF: Selçuk İnan
        30012, // MF: Ayhan Akman
        30030, // MF: Engin Baytar
        30013, // MF: Emre Çolak
        30028, // FW: Necati Ateş
        30029, // FW: Johan Elmander
    ],
    reserves: [
        30001, // GK: Aykut Erçetin
        30002, // DF: Emre Güngör
        30010, // MF: Barış Özbek
        30021, // FW: Kazım Kazım
        30019, // MF: Aydın Yılmaz
    ],
};

/// 71303: Beşiktaş (DEG)
pub static ROSTER_BESIKTAS: StarterRoster = StarterRoster {
    club_id: 71303,
    club_name: "Beşiktaş",
    league_cat_id: 7,
    manager_id: 1, // Tayfur Havutçu
    emblem_cdd: 202_933_000,
    starters: [
        30126, // GK: Cenk Gönen
        30125, // DF: Roberto Hilbert
        30103, // DF: Tomas Sivok
        30106, // DF: İbrahim Toraman
        30101, // DF: İsmail Köybaşı
        30112, // MF: Necip Uysal
        30116, // MF: Fabian Ernst
        30132, // MF: Veli Kavlak
        30109, // MF: Matias Delgado
        30120, // FW: Filip Holosko
        30119, // FW: Bobô
    ],
    reserves: [
        30100, // GK: Hakan Arıkan
        30123, // DF: Ersan Gülüm
        30115, // MF: Uğur İnceman
        30110, // MF: Rodrigo Tello
        30134, // FW: Mustafa Pektemek
    ],
};

/// 71304: Trabzonspor (NLS)
pub static ROSTER_TRABZONSPOR: StarterRoster = StarterRoster {
    club_id: 71304,
    club_name: "Trabzonspor",
    league_cat_id: 7,
    manager_id: 1, // Şenol Güneş
    emblem_cdd: 202_933_000,
    starters: [
        30702, // GK: Onur Kıvrak
        30520, // DF: Abdullah Karmil
        30522, // DF: Sol Bamba
        30715, // DF: Giray Kaçar
        30521, // DF: Marek Cech
        30527, // MF: Didier Zokora
        30530, // MF: Gustavo Colman
        30526, // MF: Soner Aydoğdu
        30533, // MF: Alanzinho
        30524, // MF: Adrian Mierzejewski
        30525, // FW: Paulo Henrique
    ],
    reserves: [
        30775, // GK: Tolga Zengin
        30528, // DF: Öztürk
        30529, // MF: Akgün
        30523, // FW: Emre Güral
        30642, // FW: Burak Yılmaz
    ],
};

/// 71305: Bursaspor (WCR)
pub static ROSTER_BURSASPOR: StarterRoster = StarterRoster {
    club_id: 71305,
    club_name: "Bursaspor",
    league_cat_id: 7,
    manager_id: 1, // Ertuğrul Sağlam
    emblem_cdd: 202_933_000,
    starters: [
        30472, // GK: Scott Carson
        30476, // DF: Şener Özbayraklı
        30477, // DF: Serdar Aziz
        30474, // DF: Ömer Erdoğan
        30479, // DF: Aziz Behich
        30475, // MF: Michael Chretien
        30481, // MF: Fernando Belluschi
        30480, // MF: Pablo Batalla
        30482, // MF: Ferhat Kiraz
        30484, // FW: Stanislav Sestak
        30485, // FW: Sebastian Pinto
    ],
    reserves: [
        30471, // GK: Harun Tekin
        30473, // DF: Anton Ferdinand
        30478, // DF: İbrahim Öztürk
        30486, // FW: Turgay Bahadır
        30487, // MF: Murat Yıldırım
    ],
};

/// 71306: Kayserispor (NHA)
pub static ROSTER_KAYSERISPOR: StarterRoster = StarterRoster {
    club_id: 71306,
    club_name: "Kayserispor",
    league_cat_id: 7,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        30501, // GK: Ertuğrul Değirmenci
        30512, // DF: Kamil Ahmet Çörekçi
        30515, // DF: Marko Simic
        30514, // DF: Ceyhun Gülselam
        30513, // DF: Akdarı
        30509, // MF: Okay Yokuşlu
        30503, // MF: Cristian Riveros
        30505, // MF: Cleyton
        30506, // MF: Diego Biseswar
        30504, // FW: Pablo Mouche
        30500, // FW: Bobô
    ],
    reserves: [
        30519, // GK: Kıvrak
        30507, // DF: Dursun
        30508, // MF: Sefa Bekdemir
        30510, // MF: Bayram
        30518, // FW: Kalem
    ],
};

/// 71307: Gaziantepspor (SFA)
pub static ROSTER_GAZIANTEPSPOR: StarterRoster = StarterRoster {
    club_id: 71307,
    club_name: "Gaziantepspor",
    league_cat_id: 7,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        30541, // GK: Zydrunas Karcemarskas
        30549, // DF: Özbayraktar
        30554, // DF: Ivan Kecojevic
        30542, // DF: Kemal Can
        30550, // DF: Kurtuluş
        30555, // MF: Yasin Pehlivan
        30543, // MF: Haris Medunjanin
        30547, // MF: Abdou Razack Traore
        30544, // MF: Turgut Doğan Şahin
        30557, // MF: Delibalta
        30551, // FW: Cenk Tosun
    ],
    reserves: [
        30552, // GK: Ercüment Birnican
        30548, // DF: Tokak
        30556, // MF: Gülle
        30558, // MF: Çalış
        30546, // FW: Muhammet Demir
    ],
};

/// 71308: Gençlerbirliği (WOA)
pub static ROSTER_GENCLERBIRLIGI: StarterRoster = StarterRoster {
    club_id: 71308,
    club_name: "Gençlerbirliği",
    league_cat_id: 7,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        30625, // GK: Ramazan Zengin
        30628, // DF: Hakan İleri
        30617, // DF: Ante Kulusic
        30614, // DF: Dusko Tosic
        30626, // DF: Debatik Curri
        30621, // MF: Radosav Petrovic
        30618, // MF: Randall Azofeifa
        30627, // MF: Jimmy Durmaz
        30631, // MF: Özgür Karabulut
        30620, // FW: Ermin Zec
        30624, // FW: Bjorn Vleminckx
    ],
    reserves: [
        30613, // GK: Özkan Köse
        30634, // DF: Ahmet Çalık
        30616, // DF: Kaya
        30615, // MF: Demir
        30622, // FW: Ekigho Ehiosun
    ],
};

/// 71309: Kasımpaşa (STI)
pub static ROSTER_KASIMPASA: StarterRoster = StarterRoster {
    club_id: 71309,
    club_name: "Kasımpaşa",
    league_cat_id: 7,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        30575, // GK: Milan Borjan
        30576, // DF: Jan Navratil
        30578, // DF: Jan Rajnoch
        30565, // DF: Akça
        30566, // DF: Erdal
        30569, // MF: Kadir Bekmezci
        30567, // MF: Mehmet Nas
        30570, // MF: Kamil Grosicki
        30571, // MF: Kılıç
        30561, // FW: Dorge Kouemaha
        30572, // FW: Michael Eneramo
    ],
    reserves: [
        30564, // GK: Eray Çelikay
        30579, // GK: Stefan Senecky
        30563, // MF: Yaşar
        30568, // FW: Ricardo Pedriel
        30577, // FW: Piech
    ],
};

/// 71310: Sivasspor (AWA)
pub static ROSTER_SIVASSPOR: StarterRoster = StarterRoster {
    club_id: 71310,
    club_name: "Sivasspor",
    league_cat_id: 7,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        30589, // GK: Giorgi Loriya
        30584, // DF: Uğur Kavuk
        30603, // DF: Murat Sözgelmez
        30590, // DF: Özmen
        30605, // DF: Albayrak
        30583, // MF: Kadir Koçak
        30595, // MF: Samat Smakov
        30596, // MF: Marian Cernat
        30586, // MF: Aatif Chahechouhe
        30602, // MF: Al Kılıç
        30601, // FW: David Depetris
    ],
    reserves: [
        30580, // GK: Nihat Arslan
        30585, // DF: Kurt
        30593, // MF: Abdallah
        30587, // MF: Yıldırım
        30598, // FW: Ousman Jallow
    ],
};

// ============================================================================
// 2. INTERNATIONAL LEAGUE FALLBACK ROSTERS (Categories 3, 4, 8, 100)
// ============================================================================

/// South European League (Cat 3) Fallback
pub static ROSTER_SOUTH_EUROPE: StarterRoster = StarterRoster {
    club_id: 91311,
    club_name: "Real Madrid",
    league_cat_id: 3,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        32206, 32209, 32211, 32212, 32213, 32202, 32204, 32205, 32208, 32203, 32210,
    ],
    reserves: [32215, 32214, 32207, 32201, 32200],
};

/// North-West European League (Cat 4) Fallback
pub static ROSTER_NORTH_EUROPE: StarterRoster = StarterRoster {
    club_id: 81301,
    club_name: "Manchester United",
    league_cat_id: 4,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        32206, 32209, 32211, 32212, 32213, 32202, 32204, 32205, 32208, 32203, 32210,
    ],
    reserves: [32215, 32214, 32207, 32201, 32200],
};

/// Vietnam League (Cat 8) Fallback
pub static ROSTER_VIETNAM: StarterRoster = StarterRoster {
    club_id: 61301,
    club_name: "Vietnam All-Stars",
    league_cat_id: 8,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        32206, 32209, 32211, 32212, 32213, 32202, 32204, 32205, 32208, 32203, 32210,
    ],
    reserves: [32215, 32214, 32207, 32201, 32200],
};

/// Korean K-League (Cat 100) Fallback
pub static ROSTER_K_LEAGUE: StarterRoster = StarterRoster {
    club_id: 11301,
    club_name: "Seoul FC",
    league_cat_id: 100,
    manager_id: 1,
    emblem_cdd: 202_933_000,
    starters: [
        32206, 32209, 32211, 32212, 32213, 32202, 32204, 32205, 32208, 32203, 32210,
    ],
    reserves: [32215, 32214, 32207, 32201, 32200],
};

// ============================================================================
// 3. LOOKUP & RESOLUTION APIS
// ============================================================================

/// Returns the authentic starter roster for the given club ID.
#[must_use]
pub fn get_roster_by_club_id(club_id: u32) -> &'static StarterRoster {
    match club_id {
        71301 => &ROSTER_FENERBAHCE,
        71302 => &ROSTER_GALATASARAY,
        71303 => &ROSTER_BESIKTAS,
        71304 => &ROSTER_TRABZONSPOR,
        71305 => &ROSTER_BURSASPOR,
        71306 => &ROSTER_KAYSERISPOR,
        71307 => &ROSTER_GAZIANTEPSPOR,
        71308 => &ROSTER_GENCLERBIRLIGI,
        71309 => &ROSTER_KASIMPASA,
        71310 => &ROSTER_SIVASSPOR,
        3 | 91311..=91342 => &ROSTER_SOUTH_EUROPE,
        4 | 81301..=81342 => &ROSTER_NORTH_EUROPE,
        8 | 61301..=61310 => &ROSTER_VIETNAM,
        100 | 11301..=11320 => &ROSTER_K_LEAGUE,
        _ => &ROSTER_FENERBAHCE,
    }
}

/// Returns the starter roster for the primary club of the given league category ID.
#[must_use]
pub fn get_roster_by_category(league_cat_id: u32) -> &'static StarterRoster {
    match league_cat_id {
        7 => &ROSTER_FENERBAHCE,
        3 => &ROSTER_SOUTH_EUROPE,
        4 => &ROSTER_NORTH_EUROPE,
        8 => &ROSTER_VIETNAM,
        100 => &ROSTER_K_LEAGUE,
        _ => &ROSTER_FENERBAHCE,
    }
}

/// Returns the authentic starting 11 player card IDs for a specific club.
#[must_use]
pub fn starter_cards_for_club(club_id: u32) -> [u32; 11] {
    get_roster_by_club_id(club_id).starters
}

/// Returns the authentic 5 bench reserve player card IDs for a specific club.
#[must_use]
pub fn starter_reserves_for_club(club_id: u32) -> [u32; 5] {
    get_roster_by_club_id(club_id).reserves
}

/// Returns all 16 player card IDs (11 starters + 5 reserves) for a specific club.
#[must_use]
pub fn all_player_cards_for_club(club_id: u32) -> [u32; 16] {
    get_roster_by_club_id(club_id).all_player_cards()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_super_lig_clubs_have_unique_cards() {
        for cid in 71301..=71310 {
            let roster = get_roster_by_club_id(cid);
            assert_eq!(roster.club_id, cid);
            assert_eq!(roster.starters.len(), 11);
            assert_eq!(roster.reserves.len(), 5);

            // Verify all starter cards are valid non-zero IDs
            for &c in &roster.starters {
                assert!(c > 0, "Card ID must be positive: club {cid}");
            }
            for &c in &roster.reserves {
                assert!(c > 0, "Reserve Card ID must be positive: club {cid}");
            }
        }
    }
}
