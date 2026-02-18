import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import json

# 1. Загрузка данных [cite: 92]
file_path = 'botsv1.json'
with open(file_path, 'r', encoding='utf-8') as f:
    raw_data = json.load(f)

# Извлекаем полезную нагрузку из ключа 'result'
results = [item['result'] for item in raw_data if 'result' in item]
df = pd.DataFrame(results)

# 2. Анализ данных WinEventLog [cite: 96]
if 'sourcetype' in df.columns:
    winevent_df = df[df['sourcetype'] == 'WinEventLog:Security'].copy()
else:
    winevent_df = df.copy() # Если поле sourcetype отсутствует, предполагаем, что всё это WinEventLog

# Определяем список подозрительных EventID. 
# 4625 - Ошибка входа, 4703 - Изменение прав, 4688 - Создание процесса (часто используется для запуска вредоносного ПО), 4720 - Создание пользователя
suspicious_event_ids = ['4625', '4703', '4688', '4720', '1102'] 

if 'EventCode' in winevent_df.columns:
    suspicious_events = winevent_df[winevent_df['EventCode'].isin(suspicious_event_ids)]
    
    # Подсчет топ-10 подозрительных событий
    top_10_winevent = suspicious_events['EventCode'].value_counts().head(10)
    
    # 3. Визуализация данных [cite: 102]
    plt.figure(figsize=(10, 6))
    sns.barplot(x=top_10_winevent.index, y=top_10_winevent.values, hue=top_10_winevent.index, palette='Reds_r', legend=False) # Используем Seaborn [cite: 106]
    plt.title('Топ-10 подозрительных событий (WinEventLog) [cite: 103]')
    plt.xlabel('EventID')
    plt.ylabel('Количество событий')
    plt.tight_layout()
    plt.show()
else:
    print("Поле EventCode не найдено в данных.")

# --- Шаблон для анализа DNS логов (данных нет в текущем JSON) ---
# Для DNS логов нужно найти нестандартные домены [cite: 101]
if 'sourcetype' in df.columns and 'stream:dns' in df['sourcetype'].unique():
    dns_df = df[df['sourcetype'] == 'stream:dns']
    if 'query' in dns_df.columns:
        # Ищем редкие домены (встречаются меньше 5 раз)
        domain_counts = dns_df['query'].value_counts()
        suspicious_domains = domain_counts[domain_counts < 5].head(10)
        
        plt.figure(figsize=(12, 6))
        sns.barplot(x=suspicious_domains.values, y=suspicious_domains.index, palette='magma')
        plt.title('Топ-10 редких/подозрительных DNS запросов')
        plt.xlabel('Количество обращений')
        plt.ylabel('Домен')
        plt.tight_layout()
        plt.show()