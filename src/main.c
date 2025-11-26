/* main.c - Application main entry point */


/*
 * This application is specific to the Nordic nRF52840-PDK board.
 *
 * button0 turns provisioned group on
 * button1 turns provisioned group off
 * there is no time delay
 * 
 * there is no support for an onOff server, no LEDs.
 * 
 * The buttons are debounced at a nominal 250ms. That value can be
 * changed as needed.
 * 
 * PLANS:
 * - monitor all raw bluetooth mesh traffic and print including at a minimum RSSI and an ID like MAC
 * - might be nice to decrypt the network layer if possible, not in handler but in a worker
 * - eventually no printing just putting into a database to be printed/used later
 *
 */

#include <zephyr/sys/printk.h>
#include <zephyr/settings/settings.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/device.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/l2cap.h>
#include <zephyr/bluetooth/hci.h>
#include <zephyr/bluetooth/mesh.h>
#include <stdio.h>
#include <zephyr/bluetooth/mesh/cfg_cli.h>

/* For sorting + summary */
#define MAX_UNIQUE_MACS  64

struct mac_summary {
    bt_addr_le_t addr;
    int32_t      rssi_sum;
    uint16_t     count;
};

static struct mac_summary summary_table[MAX_UNIQUE_MACS];
static uint8_t summary_count = 0;

/* ======================== SNIFFER CAPTURE BUFFER ======================== */
#define SNIFFER_TABLE_SIZE   256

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
static struct k_spinlock sniff_lock;

/* One-shot delayed work to stop and dump after 1 second */
static struct k_work_delayable capture_work;

// ====== MESH SNIFFER TO GET REAL MAC + RSSI ======

// static bt_addr_le_t real_physical_mac;
// static int8_t real_physical_rssi = 127;
// static bool is_mesh_packet = false;

/* This callback runs for EVERY advertising packet – captures real transmitter BEFORE Mesh processing */
static void mesh_sniffer_cb(const struct bt_le_scan_recv_info *info,
                            struct net_buf_simple *buf)
{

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
    bool mesh_flag = ((data[0] & 0x03) == 0x03) ||  /* Legacy Mesh flag in length byte */
                     (data[1] == 0x2A || data[1] == 0x2B);  /* Official Mesh AD types */

    if (!mesh_flag) {
        return;
    }

	k_spinlock_key_t key = k_spin_lock(&sniff_lock);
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

    k_spin_unlock(&sniff_lock, key);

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

/* Add these globals near the top */
static struct k_work capture_print_work;        /* runs in normal context */
static bool capture_ready_for_print = false;

/* This runs in the SAFE system workqueue — you can printk() all you want */
static void capture_print_worker(struct k_work *work)
{
    if (!capture_ready_for_print) {
        return;
    }
    capture_ready_for_print = false;

	static struct sniff_entry captured_buffer[SNIFFER_TABLE_SIZE];
    uint16_t captured_count = 0;

    k_spinlock_key_t key = k_spin_lock(&sniff_lock);
    while (sniff_tail != sniff_head && captured_count < SNIFFER_TABLE_SIZE) {
        captured_buffer[captured_count] = sniff_table[sniff_tail];
        sniff_tail = (sniff_tail + 1) % SNIFFER_TABLE_SIZE;
        captured_count++;
    }
    k_spin_unlock(&sniff_lock, key);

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

    printk("=== MESH TRAFFIC DURING BUTTON PRESS - %u packets ===\n", captured_count);

	uint32_t startms = captured[0].timestamp_ms;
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
    }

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

    printk("\n=== SUMMARY - UNIQUE TRANSMITTERS ===\n");
    printk("MAC                Count   Avg RSSI\n");
    printk("----------------------------------------\n");
    for (uint8_t s = 0; s < summary_count; s++) {
        char addr_str[BT_ADDR_LE_STR_LEN];
        bt_addr_le_to_str(&summary_table[s].addr, addr_str, sizeof(addr_str));
        int32_t avg = summary_table[s].rssi_sum / (int32_t)summary_table[s].count;
        printk("%-17s  %3u     %4d dBm\n", addr_str, summary_table[s].count, avg);
    }
    printk("=== END OF CAPTURE (%u packets) ===\n\n", captured_count);
	k_msleep(1);
}

/* This is the only thing that runs from the delayed work (in MPSL context) */
static void capture_stop_and_dump(struct k_work *work)
{
    sniffing_active = false;
    capture_ready_for_print = true;

    /* Just schedule the real printing in a safe context */
    k_work_submit(&capture_print_work);
}

/* Initialise the safe work once, e.g. in main() or bt_ready() */
void sniffer_init(void)
{
    k_work_init(&capture_print_work, capture_print_worker);
    k_work_init_delayable(&capture_work, capture_stop_and_dump);
}

/* Model Operation Codes */
#define BT_MESH_MODEL_OP_GEN_ONOFF_SET		BT_MESH_MODEL_OP_2(0x82, 0x02)

/*
 * Client Configuration Declaration
 */

static struct bt_mesh_cfg_cli cfg_cli = {
};

/*
 * Health Server Declaration
 */

static struct bt_mesh_health_srv health_srv = {
};

/*
 * Publication Declarations
 *
 * The publication messages are initialized to
 * the size of the opcode + content
 *
 * For publication, the message must be in static or global as
 * it is re-transmitted several times. This occurs
 * after the function that called bt_mesh_model_publish() has
 * exited and the stack is no longer valid.
 *
 * Note that the additional 4 bytes for the AppMIC is not needed
 * because it is added to a stack variable at the time a
 * transmission occurs.
 *
 */

BT_MESH_HEALTH_PUB_DEFINE(health_pub, 0);

BT_MESH_MODEL_PUB_DEFINE(gen_onoff_pub_cli, NULL, 2 + 2);


/*
 * Models in an element must have unique op codes.
 *
 * The mesh stack dispatches a message to the first model in an element
 * that is also bound to an app key and supports the op code in the
 * received message.
 *
 */


/*
 * OnOff Model Client Op Dispatch Table
 */

static const struct bt_mesh_model_op gen_onoff_cli_op[] = {
	// { BT_MESH_MODEL_OP_GEN_ONOFF_STATUS, BT_MESH_LEN_EXACT(1), gen_onoff_status },
	BT_MESH_MODEL_OP_END,
};

struct led_onoff_state {
	const struct gpio_dt_spec led_device;
	uint8_t current;
	uint8_t previous;
};

/*
 * Declare and Initialize Element Contexts
 * Change to select different GPIO output pins
 */

static struct led_onoff_state led_onoff_states[] = {
	{ .led_device = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios), },
	{ .led_device = GPIO_DT_SPEC_GET(DT_ALIAS(led1), gpios), },
	{ .led_device = GPIO_DT_SPEC_GET(DT_ALIAS(led2), gpios), },
	{ .led_device = GPIO_DT_SPEC_GET(DT_ALIAS(led3), gpios), },
};

/*
 *
 * Element Model Declarations
 *
 * Element 0 Root Models
 */

static const struct bt_mesh_model root_models[] = {
	BT_MESH_MODEL_CFG_SRV,
	BT_MESH_MODEL_CFG_CLI(&cfg_cli),
	BT_MESH_MODEL_HEALTH_SRV(&health_srv, &health_pub),
	BT_MESH_MODEL(BT_MESH_MODEL_ID_GEN_ONOFF_CLI, gen_onoff_cli_op,
		      &gen_onoff_pub_cli, &led_onoff_states[0]),
};



/*
 * Button to Client Model Assignments
 */

const struct bt_mesh_model *mod_cli_sw[] = {
		&root_models[3],
};

/*
 * Root and Secondary Element Declarations
 */

static const struct bt_mesh_elem elements[] = {
	BT_MESH_ELEM(0, root_models, BT_MESH_MODEL_NONE),
};

static const struct bt_mesh_comp comp = {
	.cid = BT_COMP_ID_LF,
	.elem = elements,
	.elem_count = ARRAY_SIZE(elements),
};

static const struct gpio_dt_spec sw_device[4] = {
	GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios),
	GPIO_DT_SPEC_GET(DT_ALIAS(sw1), gpios),
	GPIO_DT_SPEC_GET(DT_ALIAS(sw2), gpios),
	GPIO_DT_SPEC_GET(DT_ALIAS(sw3), gpios),
};

struct switch_data {
	uint8_t sw_num;
	uint8_t onoff_state;
	struct k_work button_work;
};


static struct switch_data sw;

static struct gpio_callback button_cb;

static uint8_t trans_id;
static uint32_t time, last_time;
static uint16_t primary_addr;
static uint16_t primary_net_idx;



static int output_number(bt_mesh_output_action_t action, uint32_t number)
{
	printk("OOB Number %06u\n", number);
	return 0;
}

static int output_string(const char *str)
{
	printk("OOB String %s\n", str);
	return 0;
}

static void prov_complete(uint16_t net_idx, uint16_t addr)
{
	printk("provisioning complete for net_idx 0x%04x addr 0x%04x\n",
	       net_idx, addr);
	primary_addr = addr;
	primary_net_idx = net_idx;

}

static void prov_reset(void)
{
	bt_mesh_prov_enable(BT_MESH_PROV_ADV | BT_MESH_PROV_GATT);
}

static uint8_t dev_uuid[16] = { 0xdd, 0xdd };

#define BUTTON_DEBOUNCE_DELAY_MS 250

/*
 * Map GPIO pins to button number
 * Change to select different GPIO input pins
 */

static uint8_t pin_to_sw(uint32_t pin_pos)
{
	switch (pin_pos) {
	case BIT(DT_GPIO_PIN(DT_ALIAS(sw0), gpios)): return 0;
	case BIT(DT_GPIO_PIN(DT_ALIAS(sw1), gpios)): return 1;
	case BIT(DT_GPIO_PIN(DT_ALIAS(sw2), gpios)): return 2;
	case BIT(DT_GPIO_PIN(DT_ALIAS(sw3), gpios)): return 3;
	}

	printk("No match for GPIO pin 0x%08x\n", pin_pos);
	return 0;
}

static void button_pressed(const struct device *dev, struct gpio_callback *cb,
			   uint32_t pin_pos)
{
	/*
	 * One button press within a 1 second interval sends an on message
	 * More than one button press sends an off message
	 */

	time = k_uptime_get_32();

	/* debounce the switch */
	if (time < last_time + BUTTON_DEBOUNCE_DELAY_MS) {
		last_time = time;
		return;
	}

	/* The variable pin_pos is the pin position in the GPIO register,
	 * not the pin number. It's assumed that only one bit is set.
	 */

	sw.sw_num = pin_to_sw(pin_pos);
	k_work_submit(&sw.button_work);
	last_time = time;
}


/*
 * Button Pressed Worker Task
 */

static void button_pressed_worker(struct k_work *work)
{
	const struct bt_mesh_model *mod_cli;
	struct bt_mesh_model_pub *pub_cli;
	struct switch_data *button_sw = &sw; //= CONTAINER_OF(work, struct switch_data, button_work);
	int err;
	uint8_t sw_idx = button_sw->sw_num;
	button_sw->onoff_state = 0;
	if (sw_idx == 0 ) {
		button_sw->onoff_state = 1;
	}

	mod_cli = mod_cli_sw[0];
	pub_cli = mod_cli->pub;

	/* If unprovisioned, just call the set function.
	 * The intent is to have switch-like behavior
	 * prior to provisioning. Once provisioned,
	 * the button and its corresponding led are no longer
	 * associated and act independently. So, if a button is to
	 * control its associated led after provisioning, the button
	 * must be configured to either publish to the led's unicast
	 * address or a group to which the led is subscribed.
	 */

	if (primary_addr == BT_MESH_ADDR_UNASSIGNED) {
		printk("unprovisioned\n");
		return;
	}

	if (pub_cli->addr == BT_MESH_ADDR_UNASSIGNED) {
		printk("No publish address for button \n");
		return;
	}
	/* ========== START 1-SECOND SNIFFER CAPTURE ========== */
    {
        /* Schedule automatic stop + dump after 1000 ms */
		k_spinlock_key_t key = k_spin_lock(&sniff_lock);
		sniff_head = sniff_tail = 0;          // clear buffer
		sniffing_active = true;
		k_spin_unlock(&sniff_lock, key);
        k_work_reschedule(&capture_work, K_MSEC(1000));
    }

    printk("Button %d → Publishing OnOff %s to 0x%04x (sniffer started)\n",
           sw_idx, button_sw->onoff_state ? "ON" : "OFF", pub_cli->addr);

    /* ========== PUBLISH THE MESSAGE ========== */
	printk("publish to 0x%04x onoff 0x%04x \n",
	       pub_cli->addr, button_sw->onoff_state);
	bt_mesh_model_msg_init(pub_cli->msg,
			       BT_MESH_MODEL_OP_GEN_ONOFF_SET);
	net_buf_simple_add_u8(pub_cli->msg, button_sw->onoff_state);
	net_buf_simple_add_u8(pub_cli->msg, trans_id++);
	err = bt_mesh_model_publish(mod_cli);
	if (err) {
		printk("bt_mesh_model_publish err %d\n", err);
	}
}

static const struct bt_mesh_prov prov = {
	.uuid = dev_uuid,
#if 1
	.output_size = 4,
	.output_actions = (BT_MESH_DISPLAY_NUMBER | BT_MESH_DISPLAY_STRING),
	.output_number = output_number,
	.output_string = output_string,

#endif
	.complete = prov_complete,
	.reset = prov_reset,
};

/*
 * Bluetooth Ready Callback
 */

static void bt_ready(int err)
{
	struct bt_le_oob oob;

	if (err) {
		printk("Bluetooth init failed (err %d)\n", err);
		return;
	}

	printk("Bluetooth initialized\n");

	err = bt_mesh_init(&prov, &comp);
	if (err) {
		printk("Initializing mesh failed (err %d)\n", err);
		return;
	}

	if (IS_ENABLED(CONFIG_SETTINGS)) {
		settings_load();
	}
	sniffer_init();

	/* Use identity address as device UUID */
	if (bt_le_oob_get_local(BT_ID_DEFAULT, &oob)) {
		printk("Identity Address unavailable\n");
	} else {
		memcpy(dev_uuid, oob.addr.a.val, 6);
	}

	bt_mesh_prov_enable(BT_MESH_PROV_GATT | BT_MESH_PROV_ADV);

/* ←←← getting the MAC and RSSI ←←← */
    bt_le_scan_cb_register(&mesh_sniffer_callbacks);
    int scan_err = bt_le_scan_start(BT_LE_SCAN_PASSIVE, NULL);
    if (scan_err) {
        printk("Passive scan failed to start (err %d) – normal if Mesh scanning\n", scan_err);
    } else {
        printk("Mesh sniffer ACTIVE – capturing real relay MACs + RSSI!\n");
    }
    /* ←←← END INSERT ←←← */

	printk("Mesh initialized\n");
}

int main(void)
{
	int err, i;

	printk("Initializing...\n");

	/* Initialize the button debouncer */
	last_time = k_uptime_get_32();

	/* Initialize button worker task*/
	k_work_init(&sw.button_work, button_pressed_worker);

	gpio_init_callback(&button_cb, button_pressed,
			   BIT(sw_device[0].pin) | BIT(sw_device[1].pin) |
			   BIT(sw_device[2].pin) | BIT(sw_device[3].pin));

	for (i = 0; i < ARRAY_SIZE(sw_device); i++) {
		if (!gpio_is_ready_dt(&sw_device[i])) {
			printk("SW%d GPIO controller device is not ready\n", i);
			return 0;
		}
		gpio_pin_configure_dt(&sw_device[i], GPIO_INPUT);
		gpio_pin_interrupt_configure_dt(&sw_device[i], GPIO_INT_EDGE_TO_ACTIVE);
		gpio_add_callback(sw_device[i].port, &button_cb);
	}

	/* Initialize the Bluetooth Subsystem */
	err = bt_enable(bt_ready);
	if (err) {
		printk("Bluetooth init failed (err %d)\n", err);
	}
	return 0;
}
