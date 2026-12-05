# Publication Readiness Report & File Inventory (TASK 009B Final Pre-Publication Gate - REV-081 Verified)

- **GitHub Repository Owner:** `iamayushsaxena`
- **GitHub Repository Name:** `AI-Cybersecurity-Threat-Detection`
- **Repository Visibility:** `Public` *(approved by owner)*
- **Intended Repository URL:** `https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection`
- **HTTPS Git Remote:** `https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection.git`
- **Repository Description:** AI-powered network intrusion detection using machine learning, UNSW-NB15 benchmark data, feature engineering, and an interactive SOC dashboard with alert monitoring and analyst triage.
- **Source-Code License:** `MIT License` (`Copyright (c) 2026 Ayush Saxena`, root [LICENSE](../LICENSE))
- **Dataset Attribution Policy:** Third-party `UNSW-NB15` dataset terms remain strictly separate from original repository source code (`https://research.unsw.edu.au/projects/unsw-nb15-dataset`, free academic use in perpetuity, commercial use prohibited without authors agreement, 5 citations documented in [DATASET_PROVENANCE.md](./DATASET_PROVENANCE.md) and [README.md](../README.md)). The MIT License does not grant rights over UNSW-NB15.
- **Approved Repository Topics (20):** `cybersecurity, machine-learning, artificial-intelligence, python, data-science, network-security, information-security, threat-detection, intrusion-detection, intrusion-detection-system, security-analytics, soc, soc-dashboard, streamlit, random-forest, scikit-learn, unsw-nb15, feature-engineering, network-traffic-analysis, data-visualization`
- **Owner UAT Approval Gate:** `APPROVED BY OWNER` ([USER_ACCEPTANCE_FEEDBACK.md](./USER_ACCEPTANCE_FEEDBACK.md))
- **Git & Publication Gate:** Repository Git initialization, commits, remote creation, and pushes remain authorized after independent review approval of `outputs/review/task009b-final-review-v2.zip` (`SHA-256: 03E033BE1E4A12FD08A7CA0D2E78F70FF6043F4E5079C6F34CAEFD8C106E7A0D`) with minor `README.md` Contact & Connect formatting update; prior review archives preserved locally.

---

## 1. Publication Hygiene & Security Audit Results

- **Disposable `.gitignore` Verification:** Verified in an isolated temporary clone with `git init`; zero prohibited files bypassed `.gitignore`.
- **Excluded Local & Private Assets (181 gitignored files excluded outside `.venv`):**
  - Raw UNSW datasets (`data/raw/UNSW_*`, `data/raw/_staging_hf/`, `data/raw/unsw_acquisition_manifest.json`)
  - Generated full synthetic development & evaluation datasets (`data/synthetic.csv`, `data/evaluation/*.csv`)
  - Trained model binaries (`models/*.joblib`, `outputs/experiments/**/*.joblib`)
  - Local UNSW & combined benchmark reports (`reports/unsw_*`, `reports/eda/unsw_*`, `reports/eda/dataset_inventory.json`, `reports/data_quality/unsw_*`, `reports/feature_engineering/unsw_*`, `reports/model_development/unsw_*`, `reports/evaluation/unsw_*`)
  - Canonical evaluation runs (`outputs/evaluations/`), runtime detection batches & triage histories (`outputs/detection/`), preserved local notebook evidence (`outputs/local_notebook_evidence/`)
  - Virtual environment, caches, IDE configs, starter ZIP & review archives (`*.zip`, `outputs/review/`)
- **License & Public Identity:** Complete standard MIT License (`Copyright (c) 2026 Ayush Saxena`) at root [LICENSE](../LICENSE); [README.md](../README.md) updated with exact mixed-case clone URL, MIT License section, and owner-approved Contact & Connect details (zero emojis, zero em dashes).
- **Tracked-Only Markdown Link Integrity (`REV-081`):** Replaced all 4 relative Markdown links referencing excluded local-only JSON artifacts (`reports/data_quality/unsw_provenance_correction.json`, `reports/eda/unsw_provenance.json`, `data/raw/unsw_acquisition_manifest.json`, `outputs/experiments/evaluation_protocol/task006_protocol.json`) with inline code paths clearly marked as local-only evidence excluded from the public repository; verified **0** broken Markdown links strictly against the 144-file tracked repository.
- **Screenshots Organization:** Approved dashboard screenshots placed cleanly in root `images/` (`8` verified Chrome CDP captures + `images/.gitkeep` + `images/README.md`) with zero duplicates remaining in `docs/images/`.
- **Notebook Sanitization (`REV-021`):** All six notebooks (`notebooks/01`–`06`) have code-cell outputs, execution counts, embedded PNGs, and transient metadata stripped (`140,156 B` total; all 6 pass `nbformat.validate()`).
- **Credential, Secret & Host Path Scan:** Regex scan across every proposed GitHub file found **0** leaked secrets, tokens, private keys, or host filesystem paths.
- **Evaluation Integrity (`REV-080`):** Historical category and UNSW subset auxiliary reports verified against canonical TASK 006 SHA-256 digests and recomputed confusion-count metrics.

---

## 2. Outstanding Pre-Publication Step (Pending Independent Approval)

1. Independent final technical review approval of `outputs/review/task009b-final-review-v2.zip`.
2. Explicit owner authorization to initialize Git, commit, configure remote `https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection.git`, push to GitHub, and configure repository About description/topics.

---

## 3. Exact Proposed Publication Inventory

- **Proposed Tracked File Count:** `144` files (`143` repository assets + this inventory report)
- **Repository Assets Payload Size (excluding this report):** `4,203,912` bytes (`4.01 MiB`)

### Top 10 Largest Proposed Tracked Files

| Rank | Size (bytes) | Relative Path |
| :---: | ---: | :--- |
| 1 | 242,301 | `images/system_information.png` |
| 2 | 210,864 | `images/model_evaluation.png` |
| 3 | 203,836 | `images/alert_queue.png` |
| 4 | 197,561 | `reports/model_development/synthetic_validation_pr_curves.png` |
| 5 | 185,272 | `images/dashboard_overview.png` |
| 6 | 183,306 | `images/analyze_traffic.png` |
| 7 | 176,462 | `reports/feature_engineering/synthetic_feature_distributions.png` |
| 8 | 174,028 | `images/analyst_triage.png` |
| 9 | 146,523 | `images/legacy_unavailable.png` |
| 10 | 132,932 | `images/alert_detail_inspector.png` |

### Complete Proposed Publication File List

| Relative Path | Size (bytes) | SHA-256 |
| :--- | ---: | :--- |
| `.github/workflows/ci.yml` | 755 | `DB1349CE5C179F7DDB0C6F4165D09FF85CABC5A42975ED5958917FD18B8337EE` |
| `.gitignore` | 1,224 | `BB7BB7B5348446EA2A9E9DBAAA1B092E30E5FDB3F9D3526EA693CFB8E71094A4` |
| `.streamlit/config.toml` | 85 | `5430EE5298D8B471084CBF99FB8092507A69FEFE5A17B8891D4C034F2B34C59D` |
| `CONTRIBUTING.md` | 5,050 | `5E0E2D75656663EBDF7E114985F9A09F72DE69A3D02D5872A4F16DC69A30865F` |
| `LICENSE` | 1,069 | `5542144457AB5C554212D7BE04DA73B2BA5176FDCD9D4F4B50510622E36BB34D` |
| `README.md` | 30,053 | `55E3A4E3AED2403C758D98B7445C239392001561B86FE237F4FE0025DF6E2A3A` |
| `SECURITY.md` | 7,877 | `C68067C68D916B21F67584E21E142DD7DCAE04FF5EE22DA0CCECD41C6AD169E1` |
| `app.py` | 96,710 | `7F163AF0F0BE048B003505A6A5BC02495610172DFC806985224E93BFAF0443C7` |
| `data/README.md` | 4,906 | `39A3591BED4B4DAA5CC38195BCD1322C3C802D7E5DBD0B1F928346EC0C218D63` |
| `data/raw/.gitkeep` | 2 | `7EB70257593DA06F682A3DDDA54A9D260D4FC514F645237F5CA74B08F8DA61A6` |
| `data/sample/demo_flows.csv` | 17,211 | `33EDB740E31EEF276B744A9D4CC7C8477FFC99BBA84FDECFC2E5E1B261FDE4C7` |
| `data/sample/uat/README.md` | 1,573 | `688E6C2ADBFA59E0BFD28C21ECDF7AE4978C5234CBABDC184B817917FE490541` |
| `data/sample/uat/uat_duplicate_header.csv` | 116 | `6F4B239EE3A5DC69277A43D6AEA83B8576813DE645C217EAC41229E25577F851` |
| `data/sample/uat/uat_invalid_numeric.csv` | 215 | `F9B4192FC255F34CDB20434DCF78BB1437278071D7FD7247866C0300A83CB233` |
| `data/sample/uat/uat_missing_feature.csv` | 191 | `619BE2EDC7CC80768391CA4A600B00C6F4F3E5D1D93FDBD9B91DD087750C4A2D` |
| `data/sample/uat/uat_valid_mixed_flows.csv` | 684 | `A4A4FD7B71980ED5E9D00F2D7B4B677E0CB9693E9308B0FDFBF805246D340517` |
| `docs/01_architecture.md` | 828 | `F58325D2EC52359BC452EA58B027489947E422C3B2A20D4F01473BC8EDBCE40B` |
| `docs/02_data_flow.md` | 901 | `7C5A1B00319D5D142898BD530BE29148A5AC182E0D99A9812B008DD16966CC6E` |
| `docs/03_dataset.md` | 759 | `A844552E3D4C6BC22CE0C14982560DE38F53085F46587D024C1AAFCE330E8B41` |
| `docs/04_modules.md` | 517 | `98F4A4048675F24F49D4D4ACDC1525AF3D5843F020B3B72AC29246FB142E71C1` |
| `docs/05_model_learning.md` | 890 | `B8155F306EF46249F1C7E79E0FD2EF412148F808213820D79571517A5DE06BC7` |
| `docs/06_execution_log_and_validation.md` | 48,311 | `3BD1AAEAECB3DB227E2205DDEFAF2B09753B58DDB7827100DC81F5D23BB976A4` |
| `docs/ALERT_CONTRACT.md` | 3,682 | `83A15498D585A34485FBB80996409D89D5DFB646FDF7C37F34DA16ED2FBDD701` |
| `docs/ARCHITECTURE.md` | 23,325 | `530959E585516D9DC9C1E76D8A76F79FC76E9445421411FBE7F542783F05EE53` |
| `docs/DASHBOARD_ARCHITECTURE.md` | 3,236 | `FA475AD44F49BD31CAD44CC8D311D49DB2BAE34D453F6940FEACF5D42B030D19` |
| `docs/DASHBOARD_GUIDE.md` | 5,229 | `9C153D8914115E3641608917A2317DF2F93240243C91D030E5EFBE3C3F59544E` |
| `docs/DASHBOARD_TESTING.md` | 3,329 | `1A819758BAE36F7FF87030C62DAA6CFF66884D6267FFB9112D72ED2075C9F07E` |
| `docs/DATASET_EXPLORATION.md` | 12,002 | `1EA5BBBAC430C27DE6CD7D056FB74823D2B86948A0AB1B9B647C9E1896ABEDE6` |
| `docs/DATASET_PROVENANCE.md` | 7,849 | `6DA7821486354231F70D8148D4B06BF86E64183FDA04234E59B60073F8A3D940` |
| `docs/DATA_CLEANING.md` | 10,630 | `991855F5002D3269EB19E885E9A06C2608AF1ED78682FEB131CD5CC48B17B68E` |
| `docs/DATA_DICTIONARY.md` | 7,016 | `AC0AEDC36173EC8D9034EE1C5C7A97FA8F8EFB5401984C3A1E178CB144C72890` |
| `docs/ERROR_ANALYSIS.md` | 3,542 | `A792A12A78F765E34154718E26447BB87FE73A854882D53CEA69324DB0020EEB` |
| `docs/EXPERIMENT_PROTOCOL.md` | 4,922 | `BE54357A75C41FF03C03DC65F4C14377F2EBF0353C5421F7380E987DEEB4BB1B` |
| `docs/FEATURE_CONTRACT.md` | 6,049 | `1FCB6B5760503EB6B308D125C9B2C4BAEA08C9D57230221DD15D31273AFC6263` |
| `docs/FEATURE_ENGINEERING.md` | 6,056 | `4D635C6E8BEA0C596694BFB23C2CA30E7AFFFD90A34EB4EA4CF656B6DB4DEFD1` |
| `docs/FINAL_EVALUATION_PROTOCOL.md` | 4,023 | `C77E6B22D23BD7240EA975CB36128C3A06208A042B6053DE30BFC10173C8BCAE` |
| `docs/GENERALIZATION_ANALYSIS.md` | 4,380 | `7D6C6AA99240D45AB97C8B4A7221BABA77E7FD426D694625C0A3618315D0936C` |
| `docs/LEARNING_GUIDE.md` | 6,344 | `FD3CFC0FDD042DBC950DD7D6B9A0D2309ABD10292D1E2E1CA1463C699C282568` |
| `docs/MODEL_ARTIFACT_CONTRACT.md` | 4,495 | `EE32AEF9D313DB0C9E1BE715FBA67E837272711D42540C588227D03F1A48F323` |
| `docs/MODEL_CARD.md` | 9,666 | `812F0F8345AAA4AC0A962169AE1B4C2675B19B2E92226710144178BF9DEE1B83` |
| `docs/MODEL_DEVELOPMENT.md` | 8,697 | `E3152CE9ABFFDE3A8A408FB10094CE38F781025D1F98A6E44AAAC93A37563C99` |
| `docs/MODEL_EVALUATION.md` | 4,128 | `4EF339525CE61DB7C9F7149996DAF5AD7593C4B7EBE3F346789DA026C5846662` |
| `docs/MODEL_REGISTRY.md` | 3,495 | `7479C0D6DACE29C0646FDA8D749D57A7A4168E8AD42961880FA77A03569510CD` |
| `docs/OPERATIONAL_LIMITATIONS.md` | 4,640 | `833C7BAFD26C65FE675D71FD8E4FE33BCA251060D1F6AE4A0D2F0A8DCCBE9B9A` |
| `docs/PORTFOLIO.md` | 4,871 | `4B19BA83DF73C36510088C0D2E10003ECF7814B65A052733D682BCB3323EF1D8` |
| `docs/PUBLICATION_READINESS.md` | _see authoritative manifest_ | _self (see `review_evidence/MANIFEST_SHA256.txt`)_ |
| `docs/README.md` | 6,046 | `FB74EDF5734EC7FE42077C6507F6A9750836AE927C6294E70D8810F02EF29E58` |
| `docs/SOC_PLAYBOOK.md` | 4,424 | `E232E33FE1F1EA0D66E3071191E157B6679040FD77B862D22F4ADEC7FB42B13C` |
| `docs/THREAT_DETECTION.md` | 5,684 | `1D825156C4143160E1743B7AADF9330E073C7AAFD7AFFE968F00C3A70C880E3F` |
| `docs/TRIAGE_WORKFLOW.md` | 4,012 | `750DA71CFA93B5B0FA73A25C4320043FEB0C7771AC7E001E8E02821A0503E747` |
| `docs/USER_ACCEPTANCE_FEEDBACK.md` | 2,769 | `04ED00A50C548D554CDF96B0D0B830B0B31F234FD8520B270CA8470EE89BE160` |
| `docs/USER_ACCEPTANCE_TESTING.md` | 8,561 | `EEB532CAF738B56B5A173FFBB37A096219A675817898EE451D6643156B84A41E` |
| `docs/images/.gitkeep` | 2 | `7EB70257593DA06F682A3DDDA54A9D260D4FC514F645237F5CA74B08F8DA61A6` |
| `docs/incidents/README.md` | 3,125 | `C906EF52CF3415F6EBFB251D8CA9C6EC4E4E35B0AE9CE3212A417BDDCF6CEDE7` |
| `images/.gitkeep` | 1 | `01BA4719C80B6FE911B091A7C05124B64EEECE964E09C058EF8F9805DACA546B` |
| `images/README.md` | 1,964 | `797273C7C69CF884648235DFEB7C9331422AB2CE3D7CE49492AA1B7384F627AE` |
| `images/alert_detail_inspector.png` | 132,932 | `0318EC33C2B352F4661FF02D1E8C9CD0EBA31794D2CDC4360E14B923E5C7B66D` |
| `images/alert_queue.png` | 203,836 | `39C6EEA31CE82DF75B9B3CD7E748FB0CDC2E2095BD4592326785E5A7487B870A` |
| `images/analyst_triage.png` | 174,028 | `CF76993212F58C90B4FBA37FAAFAADC5FC3EA6348FA9746EA567989A3444819D` |
| `images/analyze_traffic.png` | 183,306 | `A204A7AAE6EABB2B9DE821CA7C7B551DD93E1DD4114EA9E5E26C7AEEC4F39027` |
| `images/dashboard_overview.png` | 185,272 | `34DD289B612EF1C4B96EEB562F44B9C209F6DF8246510C8363183479D0B3DA93` |
| `images/legacy_unavailable.png` | 146,523 | `43D579EA1A35ABB30D2FCE6D7CE2123F2C1475ABD207E54590D9CB124EF95175` |
| `images/model_evaluation.png` | 210,864 | `223099D31FABA9A8510D02A35D4F9FA379B0167A381D1616000D052C695893B1` |
| `images/system_information.png` | 242,301 | `F7B6F05462B1537F5FD81407C2EDAEE0CC8B7702AF795D029B02D2F7C4AE29EB` |
| `models/.gitkeep` | 2 | `7EB70257593DA06F682A3DDDA54A9D260D4FC514F645237F5CA74B08F8DA61A6` |
| `notebooks/01_dataset_exploration.ipynb` | 50,784 | `974901FEA13F3070461B59365011A8342C4331400ABD434FAA9816DF93D384E7` |
| `notebooks/02_data_cleaning.ipynb` | 17,216 | `116AB9E8259CBBEC4F88494C883E1B18B631233A4F86F305A3CD3238BE7F0DAA` |
| `notebooks/03_feature_engineering.ipynb` | 32,936 | `B4E65939DF70C9E8846D61E6CB01F18767ADC2FBD5E04863A45860C35126CC0F` |
| `notebooks/04_model_comparison.ipynb` | 10,321 | `2230B04900B286952576AAFA9145AC5F65AB2D51E396C44E230CC6EA343495DE` |
| `notebooks/05_model_evaluation.ipynb` | 16,817 | `86561E2EAD2BC281541E02D610BB8C925CF0189596250E7BC353B9384B48ED60` |
| `notebooks/06_threat_detection_and_alerts.ipynb` | 12,082 | `8D5FBC9FEE74EEA8D2C43587FB2D85BFEF750466EC1320D60DB98289FCA00FCE` |
| `notebooks/README.md` | 4,911 | `DEA6428AEF62715AA4D60D91798252157314C814F4C9254D694BA883C358D42C` |
| `outputs/.gitkeep` | 2 | `7EB70257593DA06F682A3DDDA54A9D260D4FC514F645237F5CA74B08F8DA61A6` |
| `pytest.ini` | 156 | `54BE03D06D93CAAB59E21516FBA54455A125FD9D4C5C578BA7A4DE34638B2305` |
| `reports/REFERENCE_RUN.md` | 1,014 | `08A5AC13811FA3023EEB23550D720041F58AF3C2587520C7F5CACD6FE213E1EE` |
| `reports/data_quality/synthetic_quality.json` | 10,536 | `F5E0673BDF0411D51A16E78BB18E7DCE03B8E17052561F7A1E2D68BFF2E75CE1` |
| `reports/eda/synthetic_feature_distributions.png` | 103,138 | `3ED74B48646F25C99A20BE615C084D7337632F6269EDA5C24BFECB7F5124CC8B` |
| `reports/eda/synthetic_inventory.json` | 6,678 | `E5EBAFD891BA93C98F09BE4386B73B9E97CACA231EB21E8C2FAE6875FE26248E` |
| `reports/eda/synthetic_label_distribution.png` | 39,069 | `E60CD8BB080D8E9E26FCFCC33E25DDBB15E8DFC80A00D4B2EF6D84642E668851` |
| `reports/eda/synthetic_profile.json` | 6,236 | `F74308BA0073AD57558130BD9E28186FAA4AA643876644297D2DF427AD4CF3CF` |
| `reports/eda/synthetic_protocol_distribution.png` | 35,600 | `DD6FDD057ECCA8F550A7233E144F9B9709658CCE5882397845EBFD88E1FF50EE` |
| `reports/eda/synthetic_scenario_distribution.png` | 45,875 | `C9691FD9AF62783395F1BEDBBEA77CD258DFA910151B5503BFA19B36326BAC31` |
| `reports/evaluation/synthetic_alert_burden.json` | 3,256 | `22519B7ADA0965843F86CB31C012EBDD6B814BE9DBB8A32055F3E65C88ECAE94` |
| `reports/evaluation/synthetic_category_performance.json` | 5,107 | `0425B633EC88B312F60E18ADFC9126FF975D5488F6663E24FA689AAFA2DB69E6` |
| `reports/evaluation/synthetic_confusion_matrix.png` | 36,953 | `4B26B0B55AA9F4ECBC86963507D25572F8F7F0CECF5A8476A6F6A9D8ACE0A8F1` |
| `reports/evaluation/synthetic_error_analysis.json` | 1,831 | `865D4DFCDEE7F5906B74EA2E460117CD0C2217A2F9DFADFC4449BD9D47B487FE` |
| `reports/evaluation/synthetic_final_metrics.json` | 4,040 | `4C7D596CA02BB1E9BC72C6E966A93AAEBC68AA623319C9AAA37E3DE98694F6D7` |
| `reports/evaluation/synthetic_precision_recall_curve.png` | 53,636 | `3EF3844E8BA19C37E83C4C51086967C7B7F8C5803E7479B8C790375AEF47F86C` |
| `reports/evaluation/synthetic_roc_curve.png` | 62,610 | `4F6EE3F812B6CFF9010BDD57A793A18AAFD3D602A2CC54E00ABDB92E261A544D` |
| `reports/evaluation/synthetic_scenario_performance.png` | 64,523 | `3EC4BF05F6532B948758D370A4D096CE0AF1832102F8C36EFF43F0130E7F07B2` |
| `reports/evaluation/synthetic_score_distribution.png` | 40,851 | `7D2C465CC626CA2938F12182CDDC9964A4377207789BA11F87101D49E86D04AE` |
| `reports/evaluation/synthetic_validation_comparison.json` | 3,622 | `5B6D8052F4C972D56505826F3E5A4BBB3EB60DC92F06C9BD6754D69FB79D5557` |
| `reports/evaluation/synthetic_validation_comparison.png` | 41,014 | `043B4DC6D329F1DDDB569983C1B81015F57DFECB4D59A74D3EAE917600FBF446` |
| `reports/feature_engineering/synthetic_feature_ambiguity.json` | 1,592 | `60AF129C1DA2E8DE88D470697D5F92E698980F7694243F66E90F4F2B6080E622` |
| `reports/feature_engineering/synthetic_feature_correlation.png` | 108,918 | `3004B64699D0AD9B9AC1ADFC690581806F8F6C897DC72DFE3D40D884144FE17E` |
| `reports/feature_engineering/synthetic_feature_distributions.png` | 176,462 | `C3E38BC6801EF915AD00AED0F42842323CBA9005AB3EE950129A8CBE66E61962` |
| `reports/feature_engineering/synthetic_feature_profile.json` | 6,864 | `28B98D0E77C783B0CC6B5345D42A319A7C7E099628D30ED0788862D3E2A4F023` |
| `reports/local_validation/task001_r1/README.md` | 795 | `36F9083DB214357543AE440A14779F12318A56BF916A34A14970CFE1728ED67E` |
| `reports/local_validation/task001_r1/synthetic_metrics.json` | 3,501 | `A6A8ED7ED9B3AA95EC9D6A9517EDF86559F041DD5490E22BEA3AE98569C4D9E6` |
| `reports/model_development/synthetic_experiment_comparison.csv` | 3,919 | `E5C778529A583BA8F4AD6225F1E8975E74FE032C3608059BF4B7E0A8BA8F6D1F` |
| `reports/model_development/synthetic_experiment_comparison.json` | 13,849 | `A5895E24661E0B8550F54F7BEE88A3A57676699AEE7D1A8B7E278E974A585D9E` |
| `reports/model_development/synthetic_exploratory_comparison.json` | 5,720 | `7BEDF6F04594EEAC8D6B18DC8DD2AD1D3452C59EC3DB940609B695A2C499ECCA` |
| `reports/model_development/synthetic_f2_recall_precision_tradeoff.png` | 94,788 | `F529A92DAC9C114331FBB4FE1FD34D3CC530D43D2C2F1C4F8E9B6EDC6460CFC1` |
| `reports/model_development/synthetic_feature_version_comparison.json` | 4,748 | `91BD0A4F70CC3CED310790EF6EAE953086F64777FBFF8F6631ECBF9CCB9AEFDE` |
| `reports/model_development/synthetic_pr_auc_comparison.png` | 90,780 | `3DBC7BF0E8D595D9B13CF193EDE403879E2EE23BEA6F9A19CCC8C6568818090D` |
| `reports/model_development/synthetic_primary_selection.json` | 3,700 | `723011769EEDEB3BCDC7046C59EE2FC52B1BD80E298C70C5DC4E1F52E9DCE92D` |
| `reports/model_development/synthetic_validation_confusion_matrices.png` | 117,093 | `473C1ADA01DCDC7C563051826133CFE0407476275391CB22B74F7729C59ED0CE` |
| `reports/model_development/synthetic_validation_pr_curves.png` | 197,561 | `993F402C559B88FFDACE6B4BCC836F99316585EA1608B1B94855828678556616` |
| `reports/synthetic_confusion.png` | 26,763 | `5516B0E55B0A93C9F7089F025591FA4EBCC93C4F37F352040AE60BD705750225` |
| `reports/synthetic_demo_predictions.csv` | 36,303 | `B4BDF705F096B4E6AA9F870161B55C05D4F4539AD73E58846ADFDD188CB9F884` |
| `reports/synthetic_error_examples.csv` | 6,194 | `AB042387329C5544754E022B2DA5CC690EB4C33ACC9A5623A7D5A37D65AA6F41` |
| `reports/synthetic_metrics.json` | 3,359 | `0843167B0FBCB86FB67FD998FE1157BF423BC6B2133F1A54EF5BD9ACAC84FE09` |
| `reports/synthetic_pr.png` | 46,961 | `2D9702F830D79DC7A7328C2E03A06E8BB1877B21712CCC2BA7AF71A12F1185D5` |
| `requirements-dev.txt` | 51 | `FBA2B05280FEACFB998A6782C11A6D75D8AC503D262CC2A2A3E914A5C14BAD48` |
| `requirements.txt` | 113 | `7729C9982A7DAE62B390F0F96BF46EE8359FAD3837937ACC9877446484EAED44` |
| `tests/test_alerts.py` | 8,102 | `FAF9AD9EB7AE0B0A290724EAD90CAD24FCF0B26BE2CE46830B18284F8D96BA03` |
| `tests/test_dashboard.py` | 33,018 | `E057EE01086E1137D5EB8758A25B7D70823FA25D75C1A7522F5B790D977F9DAE` |
| `tests/test_dashboard_browser.py` | 30,159 | `6EE7C9E51D16C09EF0CF128A726438474CD909815130AE1B9ADC2B03C4D3CF4A` |
| `tests/test_data_quality.py` | 23,062 | `1B6448C95164C39567F2A746B73A4210C5FE55576E6CFE2A5E0EA45B18C917A1` |
| `tests/test_detection.py` | 13,898 | `29E51FD38F8D276A0A44FC191474883EF155DB28806C6146E28B55A26EC40FF5` |
| `tests/test_evaluation.py` | 25,093 | `E2763F3742ED6260CC6F51D2984CF9471A1C9C5179B0DFE1F4C5460299557867` |
| `tests/test_feature_engineering.py` | 8,896 | `F27FC25B16B88AA71043F2218D7EB441A5DB4BEB0EB73CFA7B2290AE0383873E` |
| `tests/test_ingestion.py` | 15,394 | `EB75774BEF59DCB4586A934F3D1A989843BE2ECEF9E390F33F3C2530419F5170` |
| `tests/test_model_development.py` | 20,469 | `24FA04E34A71F1DC2110E242AFB6539248BBB89AD4A1CFC4355AF8042F5CF5C2` |
| `tests/test_model_pipeline.py` | 23,266 | `4AA10D526CE7301B14FADCB1528EFF602ADB29F76551E39A0177AAF502956BEC` |
| `tests/test_model_registry.py` | 13,066 | `B19B7FDDC454FD494E23929CCA938B871C45996EC73D1EDC0EAAB5C483353E6A` |
| `tests/test_pipeline.py` | 2,203 | `06C13F481F467A3D789F3BFC040A7AD7E2827DE9EB9B97471480AC76D9769857` |
| `tests/test_schema.py` | 11,762 | `A6A7F5CE515D788120327FF5A425376FAB562CE2AD77886203A9449B890F16DC` |
| `tests/test_triage.py` | 11,585 | `506625EF3D678ED1C7BA927438F6F9CD507B1F2B3C692F699D997F6680E6CE3B` |
| `threat_detection/__init__.py` | 0 | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |
| `threat_detection/alerts.py` | 15,400 | `1E5328E2EEF04E6D95DFBCD80CAB2C667E7B0DF2468E35F696048FCAD26C9FF5` |
| `threat_detection/dashboard.py` | 49,080 | `00E3107E224B5D90C149EA659B9BF505247301F7222A257D290F95E0F6A15379` |
| `threat_detection/data_quality.py` | 36,052 | `6C635988E9EE8C751F93BAADF5336A3F063D002F0004A359F6A2F11FDE805AE2` |
| `threat_detection/detect.py` | 27,762 | `78F149B0BBBC0D7A92E2FAD2B5D9A841DC7B6B784475666DDA2153B1919A988F` |
| `threat_detection/evaluation.py` | 88,753 | `1861D01BF7930935CCD31C22A2B8F6A9AD8C6F0C5A18A2FF7284F304F7D92ED1` |
| `threat_detection/feature_engineering.py` | 4,533 | `6E40B43C70BF2998F0120473262B6576871D148A30B5865C2FFD92E77514F318` |
| `threat_detection/ingestion.py` | 13,097 | `EC4CE475C4C20C8514863D093E101DA7375BEAFD31A5C88A1C1D8BCF077CB55A` |
| `threat_detection/model_development.py` | 63,381 | `8D93CC15A90E674B39CCF750C1F9F4ADCEE61A50B56E6FCDB08AE99D19F9F9F1` |
| `threat_detection/model_pipeline.py` | 43,004 | `7041C1060C3A6F31BE71542E86F2E52C424FF65E6EB4F46DF84D74C22E99D42B` |
| `threat_detection/model_registry.py` | 23,170 | `E637C5DE1C53E11668D07605F61B9CD6465914F661FA9828F2D48DDA63EFE19C` |
| `threat_detection/schema.py` | 17,599 | `0674DCE63E76CCF7F9F1D70B4B4488E17BAA0C02C37604AAC75A72E4728C504E` |
| `threat_detection/simulate.py` | 3,169 | `EC880A001ECCDBF3537BC5F4C57CF18B898BA8A9A2B294A100B01A08917D6652` |
| `threat_detection/train.py` | 9,936 | `DCC3CB4D9E75EBE2AC67B36905E62B817ECAA8AF7C9A71AF36C435C8818C7634` |
| `threat_detection/triage.py` | 20,970 | `46188443F39031FB7BFB8206D51BCE11DF402409D535E8B88B1B8840AEB83559` |
