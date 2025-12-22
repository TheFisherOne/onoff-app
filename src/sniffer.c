// #include <zephyr/settings/settings.h>
// #include <zephyr/sys/byteorder.h>
#include <zephyr/kernel.h>
#include <zephyr/device.h>
// #include <zephyr/drivers/gpio.h>
#include <zephyr/bluetooth/bluetooth.h>
// #include <zephyr/bluetooth/conn.h>
// #include <zephyr/bluetooth/l2cap.h>
// #include <zephyr/bluetooth/hci.h>
// #include <zephyr/bluetooth/mesh.h>
#include <stdio.h>
// #include <zephyr/bluetooth/mesh/cfg_cli.h>

#include <inttypes.h>
#include <string.h>
#include <stdlib.h>
#include "battery.h"

extern void sendOnOffMessage(uint8_t onoff, uint8_t len, uint8_t *data);
extern struct k_work_delayable shutdown_work;

/* ======================== SNIFFER CAPTURE BUFFER ======================== 
*  to capture the real MAC + RSSI of Mesh packets for a short period of time
* result stored in summary_table
* the raw data is in sniff_table
* an effort was made to verify if the MACs captured were on our network in the
* hopes of making this more secure, i.e. ignore immitation packets
* but the relays just forward everything so it would be easy to fool.
*/
/* For sorting + summary */
#define SNIFFER_TABLE_SIZE   256
#define MAX_UNIQUE_MACS  64

struct mac_summary {
    bt_addr_le_t addr;
    int32_t      rssi_sum;
    uint16_t     count;
};

static struct mac_summary summary_table[MAX_UNIQUE_MACS];
static uint8_t summary_count = 0;


struct sniff_entry {
    uint32_t           timestamp_ms;
    bt_addr_le_t       addr;
    int8_t             rssi;
    uint8_t            len;
    uint8_t            data[32];
};

static struct sniff_entry sniff_table[SNIFFER_TABLE_SIZE];
static uint16_t sniff_head = 0;
static uint16_t sniff_tail = 0;
static bool     sniffing_active = false;
uint32_t startms;

int compare_avg_rssi(const void *a, const void *b){
    const struct mac_summary *ea = (const struct mac_summary *)a;
    const struct mac_summary *eb = (const struct mac_summary *)b;

    int32_t avg_a = (int32_t)ea->rssi_sum / (int32_t)ea->count;
    int32_t avg_b = (int32_t)eb->rssi_sum / (int32_t)eb->count;

    if (avg_a > avg_b) return -1;   // a comes first (stronger signal)
    if (avg_a < avg_b) return  1;   // b comes first
    return 0;
}

static void capture_print_worker(struct k_work *work)
{
    battery_init();  /* initialize battery reading system */
    // printk("\nSniffer capture complete, processing data...\n");
    sniffing_active = false;

	static struct sniff_entry captured_buffer[SNIFFER_TABLE_SIZE];
    uint16_t captured_count = 0;


    while (sniff_tail != sniff_head && captured_count < SNIFFER_TABLE_SIZE) {
        captured_buffer[captured_count] = sniff_table[sniff_tail];
        sniff_tail = (sniff_tail + 1) % SNIFFER_TABLE_SIZE;
        captured_count++;
    }


    if (captured_count == 0) {
        printk("=== NO MESH PACKETS SEEN ===\n\n");
        return;
    }

    /* Now work with captured_buffer instead of a local variable */
    struct sniff_entry *captured = captured_buffer;

    /* Sort by MAC */
    for (uint16_t i = 0; i < captured_count - 1; i++) {
        for (uint16_t j = 0; j < captured_count - i - 1; j++) {
            if (bt_addr_le_cmp(&captured[j].addr, &captured[j+1].addr) > 0) {
                struct sniff_entry tmp = captured[j];
                captured[j] = captured[j+1];
                captured[j+1] = tmp;
            }
        }
    }
#if 0
    printk("=== MESH TRAFFIC DURING BUTTON PRESS - %u packets ===\n", captured_count);

	
    for (uint16_t i = 0; i < captured_count; i++) {
        char addr_str[BT_ADDR_LE_STR_LEN];
        bt_addr_le_to_str(&captured[i].addr, addr_str, sizeof(addr_str));
		printk("%04d ", captured[i].timestamp_ms - startms );
        printk("%c%c:%c%c:%c%c  RSSI %3d dBm  | %02x %02x %02x %02x %02x %02x",
               addr_str[0], addr_str[1], addr_str[3], addr_str[4],	addr_str[6], addr_str[7],
               captured[i].rssi,
               captured[i].data[0], captured[i].data[1],
               captured[i].data[2], captured[i].data[3],
               captured[i].data[4], captured[i].data[5]);
		for(uint16_t j=6; j < captured[i].len; j++) {
			printk(" %02x", captured[i].data[j]);
		}
		printk("\n");
		k_msleep(10);
    }
#endif
    /* Build and print summary */
    summary_count = 0;
    for (uint16_t i = 0; i < captured_count; i++) {
        bt_addr_le_t *a = &captured[i].addr;
        uint8_t found = 0;
        for (uint8_t s = 0; s < summary_count; s++) {
            if (bt_addr_le_eq(a, &summary_table[s].addr)) {
                summary_table[s].rssi_sum += captured[i].rssi;
                summary_table[s].count++;
                found = 1;
                break;
            }
        }
        if (!found && summary_count < MAX_UNIQUE_MACS) {
            bt_addr_le_copy(&summary_table[summary_count].addr, a);
            summary_table[summary_count].rssi_sum = captured[i].rssi;
            summary_table[summary_count].count = 1;
            summary_count++;
        }
    }


	
	qsort(summary_table, summary_count, sizeof(struct mac_summary), compare_avg_rssi);
#ifndef HIDE_SUMMARY
    printk("\n=== SUMMARY - UNIQUE TRANSMITTERS ===\n");
    printk("TAG  MAC                 Count   Avg RSSI\n");
    printk("-----------------------------------------\n");
    for (uint8_t s = 0; s < summary_count; s++) {
        char name_str[5];
        char addr_str[BT_ADDR_LE_STR_LEN];
        bt_addr_le_to_str(&summary_table[s].addr, addr_str, sizeof(addr_str));
        addr_str[17] = '\0';
        if (addr_str[0] == 'B' && addr_str[1] == '7' &&
            addr_str[3] == 'A' && addr_str[4] == 'C') {
            strcpy(name_str, "ROOF");
        } else if (addr_str[0] == 'B' && addr_str[1] == '0' &&
                   addr_str[3] == 'C' && addr_str[4] == 'E') {
            strcpy(name_str, "SENG");
        } else if (addr_str[0] == '2' && addr_str[1] == 'F' &&
                   addr_str[3] == '9' && addr_str[4] == 'E') {
            strcpy(name_str, "BED ");
        } else {
            strcpy(name_str, "?   ");
        }

        int32_t avg = summary_table[s].rssi_sum / (int32_t)summary_table[s].count;
        printk("%s %-17s  %3u     %4d dBm\n", name_str, addr_str, summary_table[s].count, avg);
    }
    printk("=== END OF CAPTURE (%u packets) ===\n\n", captured_count);
#endif

	// k_msleep(1);
    int8_t voltage = battery_read()/100;  /* take a battery reading after the sniffer capture */
    printk("Battery voltage: %d dV\n", voltage);
	uint8_t buffer[40];
    buffer[0] = voltage;
	uint8_t inPtr=1;
    if (summary_count >2 ){
	summary_count = 2;
    }
	if (summary_count > 0){
		buffer[inPtr++] = 0x00;
		buffer[inPtr++] = summary_count;
		for (int i=0;i<summary_count;i++){
			buffer[inPtr++] = summary_table[i].addr.a.val[5];
			buffer[inPtr++] = summary_table[i].addr.a.val[4];
			buffer[inPtr++] = summary_table[i].addr.a.val[3];
			buffer[inPtr++] = summary_table[i].addr.a.val[2];
			buffer[inPtr++] = summary_table[i].addr.a.val[1];
			buffer[inPtr++] = summary_table[i].addr.a.val[0];
			
			int32_t avg = summary_table[0].rssi_sum / (int32_t)summary_table[0].count;
			buffer[inPtr++] = (uint8_t)(avg & 0xFF);
		}
	} else {
		buffer[inPtr++] = 0x00;
		// buffer[inPtr++] = 0x01;
		// buffer[inPtr++] = 0x00; //chinese bulbs really do not like a 3rd byte. Sengled is ok with it.
	}

    // inPtr = 0; // have to disable for chinese bulbs
	sendOnOffMessage(1, inPtr, buffer);  /* turn on after sniffer dump */
    k_work_schedule(&shutdown_work, K_MSEC(800));
}



/* This callback runs for EVERY advertising packet – captures real transmitter BEFORE Mesh processing */
static void mesh_sniffer_cb(const struct bt_le_scan_recv_info *info,
                            struct net_buf_simple *buf)
{
    if (!sniffing_active) {
        return;
    }
    /* 1. Only Mesh advertising packets (adv_type == 3 in NCS v3.1.1) */
    if (info->adv_type != 0x03) {
        return;
    }

    /* 2. Only PUBLIC (static) addresses – skip all random/static-random */
    if (info->addr->type != BT_ADDR_LE_PUBLIC) {
        return;
    }

    /* Filter: only Bluetooth Mesh packets */
    if (buf->len < 2) {
        return;
    }

    uint8_t *data = buf->data;
    bool mesh_flag = data[1] == 0x2A || data[1] == 0x2B;  /* Official Mesh AD types */

    if (!mesh_flag) {
        return;
    }

    uint16_t idx = sniff_head;

    sniff_table[idx].timestamp_ms = k_uptime_get_32();
    bt_addr_le_copy(&sniff_table[idx].addr, info->addr);
    sniff_table[idx].rssi = info->rssi;
    sniff_table[idx].len = MIN(buf->len, sizeof(sniff_table[idx].data));
    memcpy(sniff_table[idx].data, buf->data, sniff_table[idx].len);

    sniff_head = (sniff_head + 1) % SNIFFER_TABLE_SIZE;
    if (sniff_head == sniff_tail) {
        sniff_tail = (sniff_tail + 1) % SNIFFER_TABLE_SIZE;  /* overwrite oldest */
    }

    // /* CAPTURE THE REAL TRUTH FROM THE RADIO */
    // bt_addr_le_copy(&real_physical_mac, info->addr);
    // real_physical_rssi = info->rssi;
    // is_mesh_packet = true;

    // /* Print the raw packet details (this is your "raw callback") */
    // char addr_str[BT_ADDR_LE_STR_LEN];
    // bt_addr_le_to_str(info->addr, addr_str, sizeof(addr_str));

    // // const char *addr_type = ((info->addr->type == BT_ADDR_LE_PUBLIC) ? "PUBLIC " : "RANDOM ");

    // printk("%c%c:%c%c RSSI %3d dBm Len %2u Data %02x %02x %02x %02x\n",
    //        addr_str[0], addr_str[1], addr_str[3], addr_str[4], info->rssi, buf->len, 
    //        data[0], data[1], data[2], data[3]);
}

static struct bt_le_scan_cb mesh_sniffer_callbacks = {
    .recv = mesh_sniffer_cb,
};

/* One-shot delayed work to stop and dump after 1 second */
static struct k_work_delayable capture_print_work;

void sniffer_init(void)
{

    k_work_init_delayable(&capture_print_work, capture_print_worker);

    /* Start sniffing */
    sniff_head = 0;
    sniff_tail = 0;
    sniffing_active = true;


    /* Register the scan callback and start scanning */
    bt_le_scan_cb_register(&mesh_sniffer_callbacks);
    // int scan_err = 
    bt_le_scan_start(BT_LE_SCAN_PASSIVE, NULL);
    // if (scan_err) {
    //     printk("Passive scan failed to start (err %d) - normal if Mesh scanning\n", scan_err);
	// 	return;
    // } else {
    //     printk("Mesh sniffer ACTIVE - capturing real relay MACs + RSSI!\n");
	// }

 

    /* Schedule the capture to stop and dump after 1 second */
    startms = k_uptime_get_32();
    k_work_schedule(&capture_print_work, K_MSEC(1000));

}