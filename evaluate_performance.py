import time
import os
import matplotlib.pyplot as plt
from Block_cipher_feistel1 import FeistelCBC  # Importing your cipher class

def run_benchmark():
    cipher = FeistelCBC()
    key = cipher.generate_key()
    iv = cipher.generate_iv()
    
    # Define file sizes in bytes
    sizes = {
        "1 KB": 1024,
        "100 KB": 100 * 1024,
        "1 MB": 1024 * 1024
    }
    
    # Storage for results
    results = {}
    
    print(f"{'File Size':<10} | {'Encryption Time (s)':<20} | {'Decryption Time (s)':<20}")
    print("-" * 58)
    
    for label, size in sizes.items():
        # Generate dummy data matching the size requirements
        if label == "1 KB":
            # Injecting required academic marker "CONFIDENTIAL 0526" at the start
            marker = b"CONFIDENTIAL 0526"
            plaintext = marker + os.urandom(size - len(marker))
        else:
            plaintext = os.urandom(size)
            
        # Benchmark Encryption
        start_enc = time.perf_counter()
        ciphertext_bundle = cipher.encrypt(plaintext, key, iv)
        end_enc = time.perf_counter()
        enc_time = end_enc - start_enc
        
        # Benchmark Decryption
        start_dec = time.perf_counter()
        recovered = cipher.decrypt(ciphertext_bundle, key)
        end_dec = time.perf_counter()
        dec_time = end_dec - start_dec
        
        # Sanity check validation
        assert recovered == plaintext, f"Decryption failed for {label}!"
        
        results[label] = {"enc": enc_time, "dec": dec_time}
        print(f"{label:<10} | {enc_time:<20.6f} | {dec_time:<20.6f}")
        
    return results

def plot_results(results):
    labels = list(results.keys())
    enc_times = [results[l]["enc"] for l in labels]
    dec_times = [results[l]["dec"] for l in labels]
    
    x = range(len(labels))
    width = 0.35
    
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar([i - width/2 for i in x], enc_times, width, label='Encryption', color='#1f77b4')
    ax.bar([i + width/2 for i in x], dec_times, width, label='Decryption', color='#aec7e8')
    
    ax.set_ylabel('Time (seconds)')
    ax.set_title('Custom Feistel Cipher: Performance vs File Size')
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_yscale('log')  # Using log scale since 1MB takes significantly longer than 1KB
    ax.set_xlabel('File Size')
    ax.grid(True, which="both", ls="--", alpha=0.5)
    ax.legend()
    
    plt.tight_layout()
    plt.savefig('cipher_performance.png')
    print("\n[✓] Graphical comparison saved as 'cipher_performance.png'")
    plt.show()

if __name__ == "__main__":
    bench_data = run_benchmark()
    plot_results(bench_data)
    