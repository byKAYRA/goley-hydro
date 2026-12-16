//! Authentic Shop and Card Pack Opening Engine.
//!
//! Provides real catalog items, store tabs, pack definitions, authentic Turkish
//! card pools, and packet builders matching Joygame Goley client disassembly and
//! recorded network traces.

use crate::entry::scramble_opcode;

/// Embedded 100% authentic shop catalog (55 items, 148-byte stride, 8,148 bytes total).
pub const PKT_100_1_CATALOG: &[u8] = include_bytes!("../data/pkt_100_1.bin");

/// Embedded authentic category tabs packet (267 bytes total).
pub const PKT_100_3_CATEGORIES: &[u8] = include_bytes!("../data/pkt_100_3.bin");

/// Embedded authentic pack reveal template packet (828 bytes total).
pub const PKT_27_3_TEMPLATE: &[u8] = include_bytes!("../data/pkt_27_3_template.bin");

// =========================================================================
// Authentic Card Pools from goley_dataset.sqlite
// =========================================================================

pub const MASTER_POOL: &[u32] = &[
    116520054, // BUSQUETS (DM, 2016, CTK)
    116201079, // RONALDO (WF, 2016, QMD)
    115401104, // ROBBEN (WF, 2015, RDB)
    113202100, // MESSI (CF, 2013, CTK)
    116104154, // STURRIDGE (CF, 2016, FIB)
    116520094, // SUAREZ (ST, 2016, CTK)
    116303109, // POGBA (WM, 2016, TRZ)
    116205119, // VELA (CF, 2016, KSD)
    115101204, // VAN PERSIE (CF, 2015, MAD)
    116351354, // AKINFEEV (GK, 2016, RSD)
    116352079, // HULK (CF, 2016, BNV)
    115103109, // HAZARD (WM, 2015, ICL)
    116709109, // LOPES (AM, 2016, STI)
    116520104, // MESSI (CF, 2016, CTK)
    116401219, // LAHM (DM, 2016, RDB)
    116103044, // FABREGAS (DM, 2016, ICL)
    116452104, // DIARRA (DM, 2016, MAR)
    116101014, // DEGEA (GK, 2016, MAD)
    116204024, // GODIN (CB, 2016, ATM)
    116703179, // QUARESMA (WF, 2016, DEG)
    116404389, // BELLARABI (WF, 2016, BLL)
    116306209, // VALERO (CM, 2016, AFZ)
    116109019, // LLORIS (GK, 2016, FSS)
    115202089, // INIESTA (CM, 2015, CTK)
    116520099, // SUAREZ (ST, 2016, CTK)
    198919109, // ZIDANE (AM, 1998, FRA)
    116102174, // SANCHEZ (WF, 2016, LDC)
    115401014, // NEUER (GK, 2015, RDB)
    116401174, // BOATENG (CB, 2016, RDB)
    116205114, // VELA (CF, 2016, KSD)
    116401019, // NEUER (GK, 2016, RDB)
    116201199, // MODRIC (CM, 2016, QMD)
    116102114, // OZIL (AM, 2016, LDC)
    112303014, // BUFFON (GK, 2012, TRZ)
    116108224, // CLICHY (AM, 2016, MAG)
    116108214, // SILVA (AM, 2016, MAG)
    116708119, // EL KABIR (CF, 2016, WOA)
    116401099, // LEWANDOWSKI (ST, 2016, RDB)
    116520109, // MESSI (CF, 2016, CTK)
    110202100, // MESSI (WF, 2010, CTK)
    116707509, // MARCAL (FB, 2016, SFA)
    114925074, // SCHWEINSTEIGER (DM, 2014, GER)
    116401109, // ROBBEN (WM, 2016, RDB)
    116501189, // GUARDADO (DM, 2016, NTH)
    116404384, // BELLARABI (WF, 2016, BLL)
    116201114, // BALE (AM, 2016, QMD)
    116352244, // GARAY (CB, 2016, BNV)
    116303104, // POGBA (WM, 2016, TRZ)
    116453029, // SILVA (CB, 2016, PIR)
    116101319, // SCHWEINSTEIGER (CM, 2016, MAD)
    115202084, // INIESTA (CM, 2015, CTK)
    116402159, // HUMMELS (CB, 2016, YHN)
    116201044, // RAMOS (CB, 2016, QMD)
    116706784, // OZEK (WM, 2016, NHA)
    116401074, // RIBERY (WM, 2016, RDB)
    115201079, // RONALDO (WF, 2015, QMD)
    116401254, // MULLER (CF, 2016, RDB)
    102932214, // JI SUNG (WF, 2002, KOR)
    116201074, // RONALDO (WF, 2016, QMD)
    116451109, // LACAZETTE (WF, 2016, LOL)
    116702104, // SNEIJDER (AM, 2016, KOJ)
    116704014, // ONUR KIVRAK (GK, 2016, NLS)
];

pub const ELITE_POOL: &[u32] = &[
    102000200, // MYUNG BO (SW, 2002, KOR)
    113105073, // MICHU (AM, 2013, ANP)
    109001219, // SUNG YONG (CM, 2009, FCS)
    114911193, // TOURE (CM, 2014, CIV)
    113006039, // KWANG SUK (CB, 2013, PHS)
    106202099, // ETO (ST, 2006, CTK)
    111203100, // MATA (AM, 2011, BKN)
    114917283, // SCHWEGLER (DM, 2014, SUI)
    111452080, // GONZALEZ (CM, 2011, MAR)
    115402119, // REUS (WF, 2015, YHN)
    116452309, // MANDANDA (GK, 2016, MAR)
    111011200, // DONG GOOK (CF, 2011, JHM)
    114204149, // GABI (DM, 2014, ATM)
    114910093, // MITROGLOU (CF, 2014, GRE)
    115304043, // NAINGGOLAN (CM, 2015, WFR)
    116101313, // SCHWEINSTEIGER (CM, 2016, MAD)
    115702033, // MELO (DM, 2015, KOJ)
    108104080, // GERRARD (AM, 2008, FIB)
    112405250, // HUNTELAAR (ST, 2012, SK4)
    116108043, // KOMPANY (WB, 2016, MAG)
    114502123, // VELTMAN (CB, 2014, ASR)
    115702013, // MUSLERA (GK, 2015, KOJ)
    106104089, // GERRARD (CM, 2006, FIB)
    114304159, // PJANIC (CM, 2014, WFR)
    110100100, // ROONEY (CF, 2010, MAD)
    110014189, // EUN JUNG (CF, 2010, JJU)
    112453100, // NENE (AM, 2012, PIR)
    116401089, // MARTINEZ (CB, 2016, RDB)
    114901023, // ALVES (WB, 2014, BRA)
    115103083, // OSCAR (AM, 2015, ICL)
    116204079, // GRIEZMANN.A (ST, 2016, ATM)
    110401103, // ROBBEN (WF, 2010, RDB)
    115705303, // JOSUE (AM, 2015, WCR)
    115204109, // TURAN (WM, 2015, ATM)
    114917213, // SOMMER (GK, 2014, SUI)
    105202099, // ETO (ST, 2005, CTK)
    198919108, // ZIDANE (AM, 1998, FRA)
    107502109, // SNEIJDER (AM, 2007, ASR)
    108101073, // RONALDO (WF, 2008, MAD)
    116103809, // OSCAR (AM, 2016, ICL)
    109502160, // SUAREZ (CF, 2009, ASR)
    115303103, // TEVEZ (CF, 2015, TRZ)
    106102070, // PIRES (AM, 2006, LDC)
    115205113, // VELA (WF, 2015, KSD)
    115453029, // TIAGO.S (CB, 2015, PIR)
    116104159, // STURRIDGE (CF, 2016, FIB)
    107451089, // JUNINGHO (AM, 2007, LOL)
    116109233, // ERIKSEN (AM, 2016, FSS)
    112007119, // KEUN HO (WF, 2012, USH)
    105103040, // MAKELELE (DM, 2005, ICL)
    109301229, // KAKA (AM, 2009, AML)
    116701179, // NANI (WF, 2016, FYB)
    114922013, // BEGOVIC (GK, 2014, BIH)
    116201073, // RONALDO (WF, 2016, QMD)
    113351079, // HONDA (AM, 2013, RSD)
    112007110, // KEUN HO (WF, 2012, USH)
    116501909, // DE JONG (ST, 2016, NTH)
    108502090, // HUNTELAAR (ST, 2008, ASR)
    115108169, // AGUERO (CF, 2015, MAG)
    116520163, // TURAN (WM, 2016, CTK)
    116704073, // CARDOZO (CF, 2016, NLS)
    116703073, // TORE (WF, 2016, DEG)
];

pub const RARE_POOL: &[u32] = &[
    108304110, // TADDEI (WM, 2008, WFR)
    106204219, // PEREA (CB, 2006, ATM)
    112205239, // VELA (CF, 2012, KSD)
    109352210, // SEMSHOV (CM, 2009, BNV)
    113103099, // TORRES (ST, 2013, ICL)
    110452289, // VALBUENA (WM, 2010, MAR)
    115709089, // DURAK (CM, 2015, STI)
    113351200, // ELM (WM, 2013, RSD)
    116351669, // NATKHO (DM, 2016, RSD)
    105007130, // YOUNG MIN (WB, 2005, USH)
    116351079, // TOSIC (WM, 2016, RSD)
    114929062, // WITSEL (CM, 2014, BEL)
    112707019, // KARCEMARSKAS (GK, 2012, SFA)
    107352449, // TYMOSHCHUK (DM, 2007, BNV)
    105301210, // PIRLO (CM, 2005, AML)
    115203239, // OTAMENDI (CB, 2015, BKN)
    109104150, // BENAYOUN (AM, 2009, FIB)
    110203069, // ALBELDA (DM, 2010, BKN)
    112710679, // KAVUK (WB, 2012, AWA)
    104003200, // SUNG YONG (WB, 2004, SSB)
    115401039, // M. ALONSO (DM, 2015, RDB)
    114914072, // BOLANOS (WF, 2014, CRC)
    116352012, // LODYGIN (GK, 2016, BNV)
    111109140, // MODRIC (CM, 2011, FSS)
    116205042, // ILLARRAMENDI (CM, 2016, KSD)
    105009280, // JOO IL (WM, 2005, DFC)
    105201110, // OWEN (CF, 2005, QMD)
    114305339, // RAUL (CB, 2014, FNP)
    116706019, // ITANDJE (GK, 2016, NHA)
    110104150, // BENAYOUN (AM, 2010, FIB)
    109302120, // CESAR (GK, 2009, WML)
    114108089, // NASRI (WF, 2014, MAG)
    107451010, // COUPET (GK, 2007, LOL)
    114405252, // HUNTELAAR (CF, 2014, SK4)
    110012339, // DONG WON (ST, 2010, CND)
    114502189, // KLAASSEN (AM, 2014, ASR)
    114352282, // WITSEL (DM, 2014, BNV)
    112702170, // UIFALUSI (FB, 2012, KOJ)
    106352039, // SKRTEL (CB, 2006, BNV)
    105301010, // DIDA (GK, 2005, AML)
    116520242, // MATHIEU (CB, 2016, CTK)
    104007010, // DONG MYUNG (GK, 2004, USH)
    112201090, // BENZEMA (CF, 2012, QMD)
    106010220, // JONG KYUNG (FB, 2006, GFC)
    115108252, // FERNANDINHO (CM, 2015, MAG)
    112401078, // RIBERY (WF, 2012, RDB)
    114552118, // LIMA (CF, 2014, SLR)
    109202200, // ALVES (WB, 2009, CTK)
    114903172, // MANDZUKIC (CF, 2014, CRO)
    109012290, // SUK YONG (FB, 2009, CND)
    105102099, // REYES (WM, 2005, LDC)
    116520162, // TURAN (WM, 2016, CTK)
    115202098, // SUAREZ (CF, 2015, CTK)
    111103119, // DROGBA (ST, 2011, ICL)
    116102332, // CECH.P (GK, 2016, LDC)
    111202082, // INIESTA (AM, 2011, CTK)
    107001019, // BYUNG JI (GK, 2007, FCS)
    114703102, // SAHAN (WF, 2014, DEG)
    107501230, // SALCIDO (FB, 2007, NTH)
    110204079, // FORLAN (CF, 2010, ATM)
];

pub const SPECIAL_POOL: &[u32] = &[
    110013110, // KWANG HWAN (WM, 2010, GSB)
    112109040, // KABOUL (CB, 2012, FSS)
    106202170, // VAN BOMMEL (DM, 2006, CTK)
    115704069, // MEDJANI (CB, 2015, NLS)
    112009089, // MATHEUS (AM, 2012, DFC)
    115705071, // TUFAN (DM, 2015, WCR)
    114552051, // FEJSA (DM, 2014, SLR)
    112201159, // COENTRAO (FB, 2012, QMD)
    108451289, // TOULALAN (DM, 2008, LOL)
    116301089, // SUSO (WM, 2016, AML)
    114911071, // DOUMBIA (CF, 2014, CIV)
    114501291, // HENDRIX (CB, 2014, NTH)
    105012259, // NEAGA (ST, 2005, CND)
    109205199, // RIVAS (DM, 2009, KSD)
    116520259, // MASIP (GK, 2016, CTK)
    109452280, // VALBUENA (AM, 2009, MAR)
    110304119, // TADDEI (WF, 2010, WFR)
    110201079, // RAUL (CF, 2010, QMD)
    110103390, // ANELKA (ST, 2010, ICL)
    105402229, // KRUSKA (DM, 2005, YHN)
    111103129, // MIKEL (DM, 2011, ICL)
    102933081, // TUGAY (CM, 2002, TUR)
    115201041, // RAMOS (CB, 2015, QMD)
    112109130, // GALLAS (CB, 2012, FSS)
    105104010, // DUDEK (GK, 2005, FIB)
    105101130, // CARROLL (GK, 2005, MAD)
    104002139, // DAE HO (DM, 2004, SIC)
    106004080, // AGIC (CM, 2006, ICU)
    108302160, // BURDISSO (CB, 2008, WML)
    116204101, // TORRES (AM, 2016, ATM)
    109301089, // GATTUSO (DM, 2009, AML)
    115301891, // DESTRO (ST, 2015, AML)
    106108110, // BASEL (CF, 2006, MAG)
    108101160, // CARRICK (DM, 2008, MAD)
    105007100, // SUNG KUK (WF, 2005, USH)
    115704119, // CONSTANT (CM, 2015, NLS)
    115302101, // KOVACIC (CM, 2015, WML)
    114914041, // UMANA (CB, 2014, CRC)
    111004150, // JAE WOONG (DM, 2011, ICU)
    116704399, // CAVANDA (FB, 2016, NLS)
    111005079, // SEONG JUN (CM, 2011, DJC)
    114405051, // SANTANA (CB, 2014, SK4)
    194000180, // SUN HONG (ST, 1994, KOR)
    113305050, // BRITOS (CB, 2013, FNP)
    113301219, // CONSTANT (WB, 2013, AML)
    110303119, // AMAURI (ST, 2010, TRZ)
    115451201, // N'JIE (WF, 2015, LOL)
    110205030, // GONZALEZ (CB, 2010, KSD)
    111004519, // JUN TAE (CF, 2011, ICU)
    111203239, // MIGUEL (WB, 2011, BKN)
    107402090, // VALDES (CF, 2007, YHN)
    116109111, // LAMELA (WM, 2016, FSS)
    112301221, // NOCERINO (WM, 2012, AML)
    111015219, // CHANG HOON (WM, 2011, GWF)
    115203061, // ORBAN (FB, 2015, BKN)
    109502059, // VERTONGHEN (CB, 2009, ASR)
    107351609, // MANDRYKIN (GK, 2007, RSD)
    106402220, // KRUSKA (DM, 2006, YHN)
    109002180, // DONG GEON (ST, 2009, SIC)
    114304161, // DEROSSI.D (DM, 2014, WFR)
];

pub const NORMAL_POOL: &[u32] = &[
    111004149, // JAE JON (CM, 2011, ICU)
    114305160, // MESTO (WM, 2014, FNP)
    109014140, // HYUNG JAE (AM, 2009, JJU)
    108303140, // ANDRADE (CB, 2008, TRZ)
    112101089, // ANDERSON (AM, 2012, MAD)
    112304299, // BURDISSO (CB, 2012, WFR)
    110109049, // KABOUL (CB, 2010, FSS)
    112403410, // YESIL (CM, 2012, BLL)
    111202279, // NOLITO (WF, 2011, CTK)
    113706999, // TATAN (CM, 2013, NHA)
    111551260, // CASTRO (CM, 2011, FSP)
    112709230, // OZCAL (DM, 2012, STI)
    112705050, // STEPANOV (CB, 2012, WCR)
    110302010, // TOLDO (GK, 2010, WML)
    111401370, // SANSONE (WM, 2011, RDB)
    112702860, // CEYLAN (GK, 2012, KOJ)
    112204231, // MIRANDA (CB, 2012, ATM)
    113205040, // ELUSTONDO (CM, 2013, KSD)
    106202290, // PENA (WB, 2006, CTK)
    114905280, // LIORENTE (ST, 2014, ESP)
    115205049, // ELUSTONDO (CM, 2015, KSD)
    115453060, // CAMARA (CB, 2015, PIR)
    116102280, // CAMPBELL (WM, 2016, LDC)
    112009180, // HOUN YOUNG (WF, 2012, DFC)
    113109370, // KANE (CF, 2013, FSS)
    114203280, // FEDE (WM, 2014, BKN)
    107552159, // JORGE (WF, 2007, SLR)
    115704990, // ZENGIN (WF, 2015, NLS)
    113001270, // KWANG MIN (AM, 2013, FCS)
    115305310, // GHOULAM (FB, 2015, FNP)
    105451159, // DIATTA (CB, 2005, LOL)
    113453111, // LAVEZZI (WM, 2013, PIR)
    112304180, // CURCU (GK, 2012, WFR)
    116109330, // DAVIS (FB, 2016, FSS)
    113009819, // WON KWON (WB, 2013, DFC)
    113304469, // ROMANGNOLI (CB, 2013, WFR)
    108502259, // WIEL (WB, 2008, ASR)
    115704619, // YAVRU (WB, 2015, NLS)
    112102209, // DJOUROU (CB, 2012, LDC)
    105301129, // FIORI (GK, 2005, AML)
    110204239, // VALERA (WB, 2010, ATM)
    113708059, // KAYA (CM, 2013, WOA)
    114911300, // SAYOUBA (GK, 2014, CIV)
    112205279, // PARDO (CM, 2012, KSD)
    106502380, // SARPONG (WM, 2006, ASR)
    107009149, // TAE WOO (CM, 2007, DFC)
    112015999, // JUNG HOON (WM, 2012, GWF)
    114916130, // FORSTER (GK, 2014, ENG)
    107451399, // BETTIOL (ST, 2007, LOL)
    108004289, // SOO IL (CF, 2008, ICU)
    113704200, // COLMAN (CM, 2013, NLS)
    106303239, // GIANNICHEDDA (DM, 2006, TRZ)
    111102270, // EBOUE (FB, 2011, LDC)
    112351920, // TEN (WB, 2012, RSD)
    115401169, // GAUDINO (CM, 2015, RDB)
    116709380, // BAYRAM (WM, 2016, STI)
    109103099, // DISANTO (ST, 2009, ICL)
    116706230, // AKKAN (GK, 2016, NHA)
    111004220, // DONG HYUK (WM, 2011, ICU)
    110203020, // SALTOR (FB, 2010, BKN)
    114922070, // VISCA (WF, 2014, BIH)
];

// =========================================================================
// Pack Definitions & Store Catalog
// =========================================================================

#[derive(Debug, Clone)]
pub struct PackDefinition {
    pub sku: &'static str,
    pub pack_id: u32,
    pub name_tr: &'static str,
    pub price_gold: u32,
    pub price_joypara: u32,
    pub card_count: usize,
    pub min_grade: u8, // 0: Normal, 1: Special, 2: Rare, 3: Elite, 4: Master
}

pub static PACK_DEFINITIONS: &[PackDefinition] = &[
    // Tam Paketler (TCP)
    PackDefinition { sku: "TCP00051", pack_id: 81, name_tr: "Tam Paket (1)", price_gold: 10_000, price_joypara: 0, card_count: 1, min_grade: 0 },
    PackDefinition { sku: "TCP00061", pack_id: 84, name_tr: "Tam Paket (3)", price_gold: 15_000, price_joypara: 0, card_count: 3, min_grade: 0 },
    PackDefinition { sku: "TCP00081", pack_id: 91, name_tr: "Tam Paket (5)", price_gold: 25_000, price_joypara: 0, card_count: 5, min_grade: 0 },
    PackDefinition { sku: "TCP00011", pack_id: 6,  name_tr: "Tam Paket (10)", price_gold: 40_000, price_joypara: 0, card_count: 10, min_grade: 0 },
    PackDefinition { sku: "TCP00021", pack_id: 5,  name_tr: "Tam Paket (20)", price_gold: 80_000, price_joypara: 0, card_count: 20, min_grade: 0 },
    PackDefinition { sku: "TCP00041", pack_id: 31, name_tr: "Tam Paket (40)", price_gold: 250_000, price_joypara: 0, card_count: 40, min_grade: 0 },

    // AltÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚ÂÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±n Tam Paketler
    PackDefinition { sku: "TCP00012", pack_id: 30, name_tr: "AltÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚ÂÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±n Tam Paket (10)", price_gold: 180_000, price_joypara: 0, card_count: 10, min_grade: 2 },
    PackDefinition { sku: "TCP00022", pack_id: 29, name_tr: "AltÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚ÂÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±n Tam Paket (20)", price_gold: 300_000, price_joypara: 0, card_count: 20, min_grade: 2 },
    PackDefinition { sku: "TCP00042", pack_id: 28, name_tr: "AltÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã‚ÂÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±n Tam Paket (40)", price_gold: 500_000, price_joypara: 0, card_count: 40, min_grade: 2 },

    // Bronz Tam Paketler
    PackDefinition { sku: "TCP00010", pack_id: 36, name_tr: "Bronz Tam Paket (10)", price_gold: 40_000, price_joypara: 0, card_count: 10, min_grade: 0 },
    PackDefinition { sku: "TCP00020", pack_id: 35, name_tr: "Bronz Tam Paket (20)", price_gold: 60_000, price_joypara: 0, card_count: 20, min_grade: 0 },
    PackDefinition { sku: "TCP00040", pack_id: 34, name_tr: "Bronz Tam Paket (40)", price_gold: 100_000, price_joypara: 0, card_count: 40, min_grade: 0 },

    // Oyuncu Paketleri (PCP)
    PackDefinition { sku: "PCP10003", pack_id: 3, name_tr: "Oyuncu Paketi (3)", price_gold: 20_000, price_joypara: 0, card_count: 3, min_grade: 0 },
    PackDefinition { sku: "PCP10010", pack_id: 2, name_tr: "Oyuncu Paketi (10)", price_gold: 50_000, price_joypara: 0, card_count: 10, min_grade: 0 },
    PackDefinition { sku: "PCP10030", pack_id: 1, name_tr: "Oyuncu Paketi (30)", price_gold: 100_000, price_joypara: 0, card_count: 30, min_grade: 0 },

    // Mevki Paketleri
    PackDefinition { sku: "PCP30103", pack_id: 8,  name_tr: "Forvet Paketi (3)", price_gold: 20_000, price_joypara: 0, card_count: 3, min_grade: 1 },
    PackDefinition { sku: "PCP30203", pack_id: 9,  name_tr: "Orta Saha Paketi (3)", price_gold: 20_000, price_joypara: 0, card_count: 3, min_grade: 1 },
    PackDefinition { sku: "PCP30303", pack_id: 10, name_tr: "Defans Paketi (3)", price_gold: 20_000, price_joypara: 0, card_count: 3, min_grade: 1 },

    // JoyPara / Premium Paketler
    PackDefinition { sku: "PCP90003", pack_id: 13, name_tr: "Premium Oyuncu Paketi (3)", price_gold: 0, price_joypara: 3_900, card_count: 3, min_grade: 3 },
    PackDefinition { sku: "PCP90010", pack_id: 12, name_tr: "Premium Oyuncu Paketi (10)", price_gold: 0, price_joypara: 9_900, card_count: 10, min_grade: 3 },
    PackDefinition { sku: "TCP90030", pack_id: 37, name_tr: "Premium Tam Paket (30)", price_gold: 0, price_joypara: 19_800, card_count: 30, min_grade: 3 },

    // Ender & ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œzel Paketler
    PackDefinition { sku: "RAR00325", pack_id: 872, name_tr: "Ender Oyuncu Paketi (5)", price_gold: 50_000, price_joypara: 0, card_count: 5, min_grade: 2 },
    PackDefinition { sku: "RAR00326", pack_id: 873, name_tr: "Ender Oyuncu Paketi (3)", price_gold: 30_000, price_joypara: 0, card_count: 3, min_grade: 2 },
    PackDefinition { sku: "SPE00100", pack_id: 904, name_tr: "ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã…â€œzel Oyuncu Paketi (1)", price_gold: 15_000, price_joypara: 0, card_count: 1, min_grade: 1 },
];

pub static DEFAULT_PACK: PackDefinition = PackDefinition {
    sku: "TCP00021",
    pack_id: 5,
    name_tr: "Tam Paket (20)",
    price_gold: 80_000,
    price_joypara: 0,
    card_count: 20,
    min_grade: 0,
};

/// Resolves a pack definition by SKU string or requested pack ID.
#[must_use]
pub fn find_pack(sku: &str, req_pack_id: u32) -> &'static PackDefinition {
    let clean_sku = sku.trim_matches('\0').trim();
    if !clean_sku.is_empty() {
        if let Some(def) = PACK_DEFINITIONS.iter().find(|p| p.sku.eq_ignore_ascii_case(clean_sku)) {
            return def;
        }
    }
    if req_pack_id > 0 {
        if let Some(def) = PACK_DEFINITIONS.iter().find(|p| p.pack_id == req_pack_id) {
            return def;
        }
    }
    &DEFAULT_PACK
}

/// Resolves a pack definition by pack ID.
#[must_use]
pub fn find_pack_by_id(pack_id: u32) -> &'static PackDefinition {
    PACK_DEFINITIONS
        .iter()
        .find(|p| p.pack_id == pack_id)
        .unwrap_or(&DEFAULT_PACK)
}

// =========================================================================
// Drop Generator
// =========================================================================

/// Generates authentic card drops for a given pack definition using a PRNG seed.
#[must_use]
pub fn generate_pack_drop(pack: &PackDefinition, seed: u64) -> Vec<u32> {
    let mut rng_state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    let mut next_u32 = || {
        rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (rng_state >> 32) as u32
    };

    let mut cards = Vec::with_capacity(pack.card_count);
    for i in 0..pack.card_count {
        let roll = (next_u32() % 100) as u8;
        let card = match pack.min_grade {
            4 => {
                // Master guaranteed
                MASTER_POOL[next_u32() as usize % MASTER_POOL.len()]
            }
            3 => {
                // Premium / Elite guaranteed or Master
                if roll < 25 {
                    MASTER_POOL[next_u32() as usize % MASTER_POOL.len()]
                } else {
                    ELITE_POOL[next_u32() as usize % ELITE_POOL.len()]
                }
            }
            2 => {
                // Gold / Rare guaranteed
                if roll < 10 {
                    MASTER_POOL[next_u32() as usize % MASTER_POOL.len()]
                } else if roll < 30 {
                    ELITE_POOL[next_u32() as usize % ELITE_POOL.len()]
                } else {
                    RARE_POOL[next_u32() as usize % RARE_POOL.len()]
                }
            }
            1 => {
                // Special guaranteed
                if roll < 5 {
                    MASTER_POOL[next_u32() as usize % MASTER_POOL.len()]
                } else if roll < 15 {
                    ELITE_POOL[next_u32() as usize % ELITE_POOL.len()]
                } else if roll < 40 {
                    RARE_POOL[next_u32() as usize % RARE_POOL.len()]
                } else {
                    SPECIAL_POOL[next_u32() as usize % SPECIAL_POOL.len()]
                }
            }
            _ => {
                // Normal pack (Tam Paket, Oyuncu Paketi)
                // First card in a multi-pack has a luck boost
                if i == 0 && pack.card_count >= 10 {
                    if roll < 15 {
                        MASTER_POOL[next_u32() as usize % MASTER_POOL.len()]
                    } else if roll < 45 {
                        ELITE_POOL[next_u32() as usize % ELITE_POOL.len()]
                    } else {
                        RARE_POOL[next_u32() as usize % RARE_POOL.len()]
                    }
                } else if roll < 2 {
                    MASTER_POOL[next_u32() as usize % MASTER_POOL.len()]
                } else if roll < 8 {
                    ELITE_POOL[next_u32() as usize % ELITE_POOL.len()]
                } else if roll < 25 {
                    RARE_POOL[next_u32() as usize % RARE_POOL.len()]
                } else if roll < 60 {
                    SPECIAL_POOL[next_u32() as usize % SPECIAL_POOL.len()]
                } else {
                    NORMAL_POOL[next_u32() as usize % NORMAL_POOL.len()]
                }
            }
        };
        cards.push(card);
    }
    cards
}

// =========================================================================
// Packet Builders
// =========================================================================

/// Builds the quad-pane open packet (5, 6) S2C (710 bytes).
///
/// MEASURED from client disassembly of `sub_A86C90` case 0:
/// When offset 709 is 0, the client executes case 0 and cleanly activates
/// `CardBookPane`, `EditCardPane`, `ItemShop`, and `CardShopPane`.
#[must_use]
pub fn build_shop_quad_pane_5_6() -> Vec<u8> {
    let mut p = vec![0u8; 710];
    p[0..4].copy_from_slice(&scramble_opcode(5, 6).to_le_bytes());
    // Offset 709 is 0x00 by default (case 0 trigger)
    p
}

/// Builds category tabs packet (100, 3) S2C (267 bytes).
#[must_use]
pub fn build_shop_categories_100_3() -> Vec<u8> {
    PKT_100_3_CATEGORIES.to_vec()
}

/// Builds the shop catalog items packet (100, 1) S2C (8,148 bytes).
#[must_use]
pub fn build_shop_catalog_100_1() -> Vec<u8> {
    PKT_100_1_CATALOG.to_vec()
}

/// Builds pack purchase acknowledgement (27, 0) S2C (23 bytes).
///
/// Signals that 1 card pack was added to player's inventory.
#[must_use]
pub fn build_pack_purchase_ack_27_0(instance_id: u64, pack_id: u32) -> Vec<u8> {
    let mut p = vec![0u8; 23];
    p[0..4].copy_from_slice(&scramble_opcode(27, 0).to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes()); // count = 1 pack
    p[8..16].copy_from_slice(&instance_id.to_le_bytes());
    p[16..20].copy_from_slice(&pack_id.to_le_bytes());
    // p[20..23] zero padding
    p
}

/// Builds purchase status success (27, 2) S2C (16 bytes).
///
/// Signals transaction completion to `sub_A8BDD0`.
#[must_use]
pub fn build_purchase_success_27_2(instance_id: u64) -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0..4].copy_from_slice(&scramble_opcode(27, 2).to_le_bytes());
    p[4..8].copy_from_slice(&0u32.to_le_bytes()); // status 0 = success
    p[8..16].copy_from_slice(&instance_id.to_le_bytes());
    p
}

/// Builds pack reveal response (27, 3) S2C (828 bytes).
///
/// MEASURED at `sub_A8B0E0`:
/// - Offset 17: revealed card count (u8)
/// - Offset 22: 1
/// - Array starting at offset 26 with 8-byte stride: `(card_id: u32, flag: u32)`. Flag 1 triggers card flip animation.
/// - Offset 824..828: pack_id (u32).
#[must_use]
pub fn build_pack_reveal_27_3(pack_id: u32, cards: &[u32]) -> Vec<u8> {
    let mut p = PKT_27_3_TEMPLATE.to_vec();
    p[0..4].copy_from_slice(&scramble_opcode(27, 3).to_le_bytes());
    p[17] = cards.len().min(99) as u8;
    p[22] = 1;

    // Zero out cards area
    for b in &mut p[26..824] {
        *b = 0;
    }

    // Write card IDs
    for (i, &card_id) in cards.iter().take(99).enumerate() {
        let off = 26 + i * 8;
        p[off..off + 4].copy_from_slice(&card_id.to_le_bytes());
        p[off + 4..off + 8].copy_from_slice(&1u32.to_le_bytes()); // flip animation flag
    }

    // Pack ID at tail
    p[824..828].copy_from_slice(&pack_id.to_le_bytes());
    p
}

/// Builds pack consumed acknowledgement (27, 4) S2C (16 bytes).
///
/// Signals that the pack instance was consumed from inventory.
#[must_use]
pub fn build_pack_consumed_27_4(instance_id: u64) -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0..4].copy_from_slice(&scramble_opcode(27, 4).to_le_bytes());
    p[4..8].copy_from_slice(&0u32.to_le_bytes()); // status 0 = success
    p[8..16].copy_from_slice(&instance_id.to_le_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_binaries_length() {
        assert_eq!(PKT_100_1_CATALOG.len(), 8148);
        assert_eq!(PKT_100_3_CATEGORIES.len(), 267);
        assert_eq!(PKT_27_3_TEMPLATE.len(), 828);
    }

    #[test]
    fn test_pack_find() {
        let p = find_pack("TCP00021", 5);
        assert_eq!(p.sku, "TCP00021");
        assert_eq!(p.card_count, 20);

        let p2 = find_pack("TCP00011", 6);
        assert_eq!(p2.sku, "TCP00011");
        assert_eq!(p2.card_count, 10);
    }

    #[test]
    fn test_pack_drop_generation() {
        let pack = find_pack("TCP00021", 5);
        let drop = generate_pack_drop(pack, 12345678);
        assert_eq!(drop.len(), 20);
        for &cid in &drop {
            assert!(cid > 100_000_000);
        }
    }

    #[test]
    fn test_packet_builders() {
        let p_5_6 = build_shop_quad_pane_5_6();
        assert_eq!(p_5_6.len(), 710);
        assert_eq!(p_5_6[709], 0);

        let p_27_0 = build_pack_purchase_ack_27_0(0xFB6813, 5);
        assert_eq!(p_27_0.len(), 23);

        let p_27_2 = build_purchase_success_27_2(0xFB6813);
        assert_eq!(p_27_2.len(), 16);

        let cards = vec![116702104, 116703174, 116704014];
        let p_27_3 = build_pack_reveal_27_3(5, &cards);
        assert_eq!(p_27_3.len(), 828);
        assert_eq!(p_27_3[17], 3);

        let p_27_4 = build_pack_consumed_27_4(0xFB6813);
        assert_eq!(p_27_4.len(), 16);
    }
}

#[cfg(test)]
mod hydro_shop_tests {
    use super::*;

    #[test]
    fn pack_drop_is_deterministic_for_same_seed() {
        let pack = find_pack_by_id(1);
        let a = generate_pack_drop(pack, 42);
        let b = generate_pack_drop(pack, 42);
        assert_eq!(a, b);
        assert!(!a.is_empty());
    }
}
#[cfg(test)]
mod hydro_shop_catalog_tests {
    use super::*;

    #[test]
    fn pack_lookup_by_id_returns_valid_pack_definition() {
        for id in 1..=5 {
            let p = find_pack_by_id(id);
            assert!(p.pack_id > 0);
        }
    }
}
/// Error returned when a player cannot afford a pack purchase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurchaseError {
    InsufficientGold { required: u32, available: u32 },
    InsufficientJoyPara { required: u32, available: u32 },
}

/// Validates and deducts Gold/JoyPara for pack, returning generated card drops on success.
pub fn try_purchase_pack(
    pack: &PackDefinition,
    gold: &mut u32,
    joypara: &mut u32,
    seed: u64,
) -> Result<Vec<u32>, PurchaseError> {
    if *gold < pack.price_gold {
        return Err(PurchaseError::InsufficientGold {
            required: pack.price_gold,
            available: *gold,
        });
    }
    if *joypara < pack.price_joypara {
        return Err(PurchaseError::InsufficientJoyPara {
            required: pack.price_joypara,
            available: *joypara,
        });
    }
    *gold -= pack.price_gold;
    *joypara -= pack.price_joypara;
    Ok(generate_pack_drop(pack, seed))
}
#[cfg(test)]
mod hydro_shop_purchase_tests {
    use super::*;

    #[test]
    fn try_purchase_pack_rejects_insufficient_gold() {
        let pack = find_pack("TCP00051", 0);
        let mut gold = 100;
        let mut jp = 0;
        let err = try_purchase_pack(pack, &mut gold, &mut jp, 7).unwrap_err();
        assert_eq!(err, PurchaseError::InsufficientGold { required: pack.price_gold, available: 100 });
        assert_eq!(gold, 100);
    }

    #[test]
    fn try_purchase_pack_deducts_balance_and_returns_cards() {
        let pack = find_pack("TCP00051", 0);
        let mut gold = pack.price_gold + 500;
        let mut jp = pack.price_joypara;
        let cards = try_purchase_pack(pack, &mut gold, &mut jp, 99).unwrap();
        assert_eq!(gold, 500);
        assert_eq!(cards.len(), pack.card_count);
    }
}