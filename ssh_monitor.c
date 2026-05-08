/*
 * SSH FAILED LOGIN MONITOR
 * Watches for failed SSH attempts and logs them
 * Compile: gcc -o ssh_monitor ssh_monitor.c
 * Run: ./ssh_monitor
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define LOG_FILE "/data/data/com.termux/files/home/../usr/var/log/auth.log"
#define ALERT_FILE "failed_attempts.log"
#define MAX_LINE 1024

// Structure to store failed attempt
typedef struct {
    char ip[50];
    char username[50];
    char timestamp[100];
    int count;
} FailedAttempt;

FailedAttempt attempts[100];
int attempt_count = 0;

// Get current timestamp
void get_current_time(char *buffer, int size) {
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    strftime(buffer, size, "%Y-%m-%d %H:%M:%S", t);
}

// Check if IP already exists
int find_ip(const char *ip) {
    for (int i = 0; i < attempt_count; i++) {
        if (strcmp(attempts[i].ip, ip) == 0) {
            return i;
        }
    }
    return -1;
}

// Log failed attempt
void log_failed_attempt(const char *ip, const char *username) {
    char timestamp[100];
    get_current_time(timestamp, sizeof(timestamp));
    
    int index = find_ip(ip);
    if (index >= 0) {
        attempts[index].count++;
    } else if (attempt_count < 100) {
        strcpy(attempts[attempt_count].ip, ip);
        strcpy(attempts[attempt_count].username, username);
        strcpy(attempts[attempt_count].timestamp, timestamp);
        attempts[attempt_count].count = 1;
        attempt_count++;
    }
    
    // Write to alert file
    FILE *alert = fopen(ALERT_FILE, "a");
    if (alert) {
        fprintf(alert, "[%s] Failed SSH attempt - IP: %s, User: %s\n", 
                timestamp, ip, username);
        fclose(alert);
    }
}

// Analyze log file
void analyze_logs() {
    FILE *log = fopen(LOG_FILE, "r");
    if (!log) {
        printf("Creating sample log file for demo...\n");
        // Create sample log for testing
        FILE *sample = fopen("sample_auth.log", "w");
        fprintf(sample, "Feb 8 10:15:30 localhost sshd[1234]: Failed password for root from 192.168.1.100 port 54322 ssh2\n");
        fprintf(sample, "Feb 8 10:16:45 localhost sshd[1235]: Failed password for admin from 10.0.0.50 port 43211 ssh2\n");
        fprintf(sample, "Feb 8 10:18:22 localhost sshd[1236]: Failed password for root from 192.168.1.100 port 54323 ssh2\n");
        fclose(sample);
        log = fopen("sample_auth.log", "r");
    }
    
    if (!log) {
        printf("Error: Cannot open log file\n");
        return;
    }
    
    char line[MAX_LINE];
    while (fgets(line, sizeof(line), log)) {
        // Look for "Failed password" pattern
        if (strstr(line, "Failed password")) {
            // Extract IP address (simple parsing)
            char ip[50] = "";
            char username[50] = "";
            
            // Find "from" keyword for IP
            char *from = strstr(line, "from ");
            if (from) {
                sscanf(from + 5, "%49s", ip);
            }
            
            // Find "for" keyword for username
            char *for_user = strstr(line, "for ");
            if (for_user) {
                sscanf(for_user + 4, "%49s", username);
            }
            
            if (strlen(ip) > 0) {
                log_failed_attempt(ip, username);
            }
        }
    }
    fclose(log);
}

// Print report
void print_report() {
    printf("\n╔════════════════════════════════════════════╗\n");
    printf("║     SSH FAILED LOGIN MONITOR REPORT       ║\n");
    printf("╚════════════════════════════════════════════╝\n\n");
    
    if (attempt_count == 0) {
        printf("✅ No failed SSH attempts detected!\n");
        return;
    }
    
    printf("📊 SUSPICIOUS IP ADDRESSES:\n\n");
    for (int i = 0; i < attempt_count; i++) {
        printf("   🔴 IP: %s\n", attempts[i].ip);
        printf("      Username attempted: %s\n", attempts[i].username);
        printf("      Failed attempts: %d\n", attempts[i].count);
        
        if (attempts[i].count > 5) {
            printf("      ⚠️  WARNING: Multiple attempts - Possible brute force!\n");
        }
        printf("\n");
    }
    
    printf("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
    printf("💾 Logs saved to: %s\n", ALERT_FILE);
}

int main() {
    printf("\n🔒 SSH Security Monitor Starting...\n");
    printf("Monitoring for failed login attempts\n\n");
    
    analyze_logs();
    print_report();
    
    printf("\n✅ Monitor complete! Run again to check new attempts.\n");
    return 0;
}
