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
 * in order to run on the Thingy:53 it can only require 1 button
 * make button 1 turn on the group, wait the 1 second sniffer time, then turn off the group
 *  + but ALSO add propreitary data to the end of the OFF message.
 *
 */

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
#include <inttypes.h>
#include <zephyr/pm/device.h>

#include <zephyr/random/random.h>

// low power includes
#include <inttypes.h>
#include <zephyr/drivers/hwinfo.h>
#include <zephyr/drivers/comparator.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/poweroff.h>
#include <zephyr/sys/util.h>
#include <nrfx_power.h>

#define NON_WAKEUP_RESET_REASON (RESET_PIN | RESET_SOFTWARE | RESET_POR | RESET_DEBUG)

#if defined(CONFIG_GRTC_WAKEUP_ENABLE)
#include <zephyr/drivers/timer/nrf_grtc_timer.h>
#define DEEP_SLEEP_TIME_S 300
#endif
#if defined(CONFIG_GPIO_WAKEUP_ENABLE)
static const struct gpio_dt_spec sw0 = GPIO_DT_SPEC_GET(DT_ALIAS(sw0), gpios);
#endif
#if defined(CONFIG_LPCOMP_WAKEUP_ENABLE)
static const struct device *comp_dev = DEVICE_DT_GET(DT_NODELABEL(comp));
#endif

void sniffer_init(void);

// static const struct gpio_dt_spec led = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios);

void sendOnOffMessage(uint8_t onoff, uint8_t len, uint8_t *data);
// static struct switch_data sw;

// static struct gpio_callback button_cb;

static uint8_t trans_id;
static uint16_t primary_addr;
static uint16_t primary_net_idx;

bool g_woke_from_button = false;

void print_reset_cause(uint32_t reset_cause)
{
	if (reset_cause & RESET_DEBUG) {
		printk("Reset by debugger.\n");
	}  if (reset_cause & RESET_CLOCK) {
		printk("Wakeup from System OFF by GRTC.\n");
	}  if (reset_cause & RESET_LOW_POWER_WAKE) {
		printk("Wakeup from System OFF by GPIO.\n");
	} 
	// else  {
		// printk("raw RESET cause 0x%08X.\n", reset_cause);
	// }
}

/* Model Operation Codes */
#define BT_MESH_MODEL_OP_GEN_ONOFF_SET		BT_MESH_MODEL_OP_2(0x82, 0x02)
#define BT_MESH_MODEL_OP_GEN_ONOFF_SET_ACK   BT_MESH_MODEL_OP_2(0x82, 0x02)
#define BT_MESH_MODEL_OP_GEN_ONOFF_SET_UNACK  BT_MESH_MODEL_OP_2(0x82, 0x03)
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

BT_MESH_MODEL_PUB_DEFINE(gen_onoff_pub_cli, NULL, 32);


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
		      &gen_onoff_pub_cli, NULL),
};



/*
 * Button to Client Model Assignments
 */

const struct bt_mesh_model *mod_cli_sw[] = {
		&root_models[3],
};
static const struct gpio_dt_spec led = GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios);

void sendOnOffMessage(uint8_t onoff, uint8_t len, uint8_t *data)
{
    gpio_pin_configure_dt(&led, GPIO_OUTPUT_ACTIVE);  // ON
    k_msleep(100);
    gpio_pin_toggle_dt(&led);  // OFF (active-low)   
    
    const struct bt_mesh_model *mod_cli = mod_cli_sw[0];
    struct bt_mesh_model_pub *pub = mod_cli->pub;

    if (pub->addr == BT_MESH_ADDR_UNASSIGNED) {
        printk("No publish address\n");
        return;
    }
	// pub->delayable = 0;  // immediate send
	
	pub->retransmit = BT_MESH_PUB_TRANSMIT(2, 120); // 2 retransmits, ms interval
	// pub->count = 3;	  // no retransmits
	// pub->send_rel = false; // no reliable transport

    printk("Sending OnOff %s to 0x%04x (uptime %d ms)flags:%x queue: %x\n",
           onoff ? "ON" : "OFF", pub->addr, (int)k_uptime_get(), (int)pub->timer.work.flags,(int)pub->timer.work.queue);

    /* Build message directly into the model's publish buffer to avoid a copy. */
    net_buf_simple_reset(pub->msg);
    bt_mesh_model_msg_init(pub->msg, BT_MESH_MODEL_OP_GEN_ONOFF_SET_UNACK);
    net_buf_simple_add_u8(pub->msg, onoff);

    net_buf_simple_add_u8(pub->msg, trans_id++);
    net_buf_simple_add_u8(pub->msg, 0);
    net_buf_simple_add_u8(pub->msg, 0);

    if (len && data) {
        size_t tail = net_buf_simple_tailroom(pub->msg);
        size_t add_len = (len > tail) ? tail : len;
        if (add_len) {
            net_buf_simple_add_mem(pub->msg, data, add_len);
        }
    }

    // int err = 
    bt_mesh_model_publish(mod_cli);

	// printk("bt_mesh_model_publish returned: %d flags: %x queue: %x\n", err, (int)pub->timer.work.flags,(int)pub->timer.work.queue);

}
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
#define BTN0_NODE DT_ALIAS(sw0)
// static const struct gpio_dt_spec sw_device = GPIO_DT_SPEC_GET_OR(BT0_NODE, gpios,{0});

struct switch_data {
	uint8_t sw_num;
	uint8_t onoff_state;
	struct k_work button_work;
};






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


static const struct bt_mesh_prov prov = {
	.uuid = dev_uuid,
#if 1
	.output_size = 6,
	.output_actions = (BT_MESH_DISPLAY_NUMBER | BT_MESH_DISPLAY_STRING),
	.output_number = output_number,
	.output_string = output_string,

#endif
	.complete = prov_complete,
	.reset = prov_reset,
};
struct k_work_delayable shutdown_work;
/* work input is a dummy so that this can be scheduled to run after a timeout 
* ie: k_work_schedule(&shutdown_work, K_MSEC(400));
*/
static void clean_shutdown_and_poweroff(struct k_work *work)
{
	printk("Preparing clean shutdown...uptime %d \n", (int)k_uptime_get());

	/* 1. Stop all advertising / connections / mesh activity */
	bt_mesh_suspend();                  // Very important for mesh!

	/* 2. Disable Bluetooth completely */
	bt_disable();

	/* 3. Wait until Bluetooth is really disabled
		*     (bt_disable is asynchronous) */
	while (bt_is_ready()) {
		k_sleep(K_MSEC(10));
	}
	// printk("Bluetooth fully disabled\n");

	/* 4. Optional but recommended: reset mesh stack state that
			is not persisted in settings (trans_id, etc.) */
	trans_id = (uint8_t)sys_rand32_get() & 0xFF;

	/* 5. Flush console so logs actually appear */
	k_sleep(K_MSEC(100));

	/* 6. Re-arm the button wakeup exactly like on cold boot */
	gpio_pin_interrupt_configure_dt(&sw0, GPIO_INT_DISABLE);
	gpio_pin_interrupt_configure_dt(&sw0, GPIO_INT_LEVEL_LOW);

	// printk("Entering System OFF - next wake on button\n");
	k_sleep(K_MSEC(100));   // final log flush

	sys_poweroff();         // → current drops to ≈ 0.3–0.7 µA on 52840
}


static void delayed1_publish_handler(struct k_work *work)
{
    // This code runs in sysworkq context
    sendOnOffMessage(1, 0, NULL);
	k_work_init_delayable(&shutdown_work, clean_shutdown_and_poweroff);
    k_work_schedule(&shutdown_work, K_MSEC(400));
}

static struct k_work_delayable delayed1_work;



/*
 * Bluetooth Ready Callback
 */

static void bt_ready(int err)
{

	// struct bt_le_oob oob;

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

	// bt_mesh_resume();
	if (IS_ENABLED(CONFIG_SETTINGS)) {
		settings_load();
	}

	// If the client model has no publication address set, the stack deliberately blocks the transmission and 
	// prints "No publish address for button"
	const struct bt_mesh_model *model = mod_cli_sw[0];  // Your Generic OnOff Client
    struct bt_mesh_model_pub *pub = model->pub;

    if (pub->addr == BT_MESH_ADDR_UNASSIGNED) {
        printk("Restoring pub state after load/System OFF\n");
        pub->addr = 0xc000;              // Your group address (change if needed)
        pub->key = 1;                    // AppKey index (usually 0)
        pub->ttl = BT_MESH_TTL_DEFAULT;  // Default TTL (0 = network default)
                     // not Use reliable transport (segmented messages) forces immediate send
        printk("Pub manually overridden: addr=0x%04x, key=%u\n", pub->addr, pub->key);
    } else {
        printk("Pub valid from settings: addr=0x%04x\n", pub->addr);
    }	
	// pub->period = 0;                 // Disable periodic publishing
	// pub->fast_period = 0;
	// pub->count = 0;
	// pub->retransmit = 0;             // No retransmits (or BT_MESH_PUB_RETRANSMIT(1, 20) for retries)
	// pub->send_rel = false; 


	/* ←←← getting the MAC and RSSI ←←← */
    // sniffer_init();
	sendOnOffMessage(0, 0, NULL); 
	// k_work_init_delayable(&delayed1_work, delayed1_publish_handler);
    // k_work_schedule(&delayed1_work, K_MSEC(1000));
	// return;

	
	sniffer_init();


}

int main(void)
{
    int err, rc;
    // Ensure shutdown work is initialized before other modules may schedule it
    k_work_init_delayable(&shutdown_work, clean_shutdown_and_poweroff);
    uint32_t reset_cause = 0;

    /* LED proof: Blinks on EVERY boot (proves CPU wakes) */
    
    if (device_is_ready(led.port)) {
        gpio_pin_configure_dt(&led, GPIO_OUTPUT_ACTIVE);  // ON
        k_msleep(100);
        gpio_pin_toggle_dt(&led);  // OFF (active-low)
        // k_msleep(100);
    }

    printk("Starting Pager App\n");

    const struct device *const cons = DEVICE_DT_GET(DT_CHOSEN(zephyr_console));
    if (!device_is_ready(cons)) {
        printk("Console not ready!\n");
        return 0;
    }

    hwinfo_get_reset_cause(&reset_cause);
    hwinfo_clear_reset_cause();
    print_reset_cause(reset_cause);

    // Force UART resume (logs appear post-wake)
    pm_device_action_run(cons, PM_DEVICE_ACTION_RESUME);
    k_msleep(50);  // Stabilize

    k_msleep(10*1000);  // Allow time for console to be ready);

    gpio_pin_configure_dt(&led, GPIO_OUTPUT_ACTIVE);  // ON
    k_msleep(200);
    gpio_pin_toggle_dt(&led);  // OFF (active-low)

    /* Configure sw0: Input + Pull-up (SW0 pulls low on press) */
    rc = gpio_pin_configure_dt(&sw0, GPIO_INPUT | GPIO_PULL_UP);
    if (rc < 0) {
        printk("Could not configure sw0 GPIO (%d)\n", rc);
        return 0;
    }

    /* Disable to clear any pending latches (from POR or prev wake) */
    rc = gpio_pin_interrupt_configure_dt(&sw0, GPIO_INT_DISABLE);
    if (rc < 0) {
        printk("Disable sw0 int failed (%d)\n", rc);
    }

    g_woke_from_button = (reset_cause & RESET_LOW_POWER_WAKE) != 0;
    printk("Wake from button? %s (cause=0x%08X)\n", g_woke_from_button ? "YES" : "NO", reset_cause);

#if dosomethingdifferentonfirstboot
    if (!g_woke_from_button) {
        /* KEY FIX: Use GPIO_INT_LOW for System OFF wake (sets SENSE=Low, generates PORT/DETECT) */
        rc = gpio_pin_interrupt_configure_dt(&sw0, GPIO_INT_LEVEL_LOW);
        if (rc < 0) {
            printk("Could not configure sw0 wakeup int (%d)\n", rc);
            return 0;
        }
        printk("First boot complete - entering System OFF until button press\n");
        k_msleep(2000);  // Flush logs
        sys_poweroff();  // Now wakes on SW0 low (button press)!
    }
#endif
    /* Post-wake: Clear latch (NRF_GPIO->LDETECT) via disable/re-enable */
    rc = gpio_pin_interrupt_configure_dt(&sw0, GPIO_INT_DISABLE);
    if (rc < 0) {
        printk("Post-wake disable failed (%d)\n", rc);
    }
    /* Re-arm for next cycle (optional: use GPIO_INT_EDGE_FALLING here if you want runtime interrupts post-boot) */
    rc = gpio_pin_interrupt_configure_dt(&sw0, GPIO_INT_LEVEL_LOW);
    if (rc < 0) {
        printk("Re-arm sw0 int failed (%d)\n", rc);
    }

    printk(">>> BUTTON WAKE CONFIRMED! Starting Bluetooth...\n");

    trans_id = (uint8_t)sys_rand32_get() & 0xFF;
    // printk("Using trans_id %d\n", trans_id);

    err = bt_enable(bt_ready);
    if (err) {
        printk("bt_enable ERROR (%d)\n", err);
        k_msleep(200);
        sys_poweroff();
    }

    return 0;
}