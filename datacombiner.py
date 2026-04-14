import pandas as pd
import os


folder_path = "C:/Users/daksh/code/Intrusion_detection/cicids"

# List all CSV files
csv_files = [f for f in os.listdir(folder_path) if f.endswith(".csv")]

df_list = []
for file in csv_files:
    file_path = os.path.join(folder_path, file)
    df = pd.read_csv(file_path)
    df_list.append(df)


combined_df = pd.concat(df_list, ignore_index=True)

# Save combined dataset
combined_df.to_csv("combined_cicids.csv", index=False)

print("Dataset combined successfully!")