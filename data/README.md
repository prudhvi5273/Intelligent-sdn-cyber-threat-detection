# CICIDS2017 Dataset Directory

Place the **CICIDS2017** `MachineLearningCVE` CSV files inside `data/raw/`.

Large raw CSVs and archives are excluded from Git via `.gitignore`.

## Expected Files (`MachineLearningCVE`)
- `Monday-WorkingHours.pcap_ISCX.csv`
- `Tuesday-WorkingHours.pcap_ISCX.csv`
- `Wednesday-workingHours.pcap_ISCX.csv`
- `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
- `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
- `Friday-WorkingHours-Morning.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`

## Obtaining the Dataset
1. **Official UNB CIC Portal:** https://www.unb.ca/cic/datasets/ids-2017.html (`MachineLearningCSV.zip`)
2. **Kaggle CLI:**
   ```powershell
   kaggle datasets download -d cicdataset/cicids2017 -p data/raw --unzip
   ```
