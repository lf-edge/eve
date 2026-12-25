package types

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultValue(t *testing.T) {
	specMap := NewConfigItemSpecMap()
	for _, item := range specMap.GlobalSettings {
		t.Logf("Testing if default value and spec matches for %s", item.Key)
		defaultValue := item.DefaultValue()
		if item.ItemType == ConfigItemTypeInt {
			assert.Equal(t, item.IntDefault, defaultValue.IntValue)
		} else if item.ItemType == ConfigItemTypeBool {
			assert.Equal(t, item.BoolDefault, defaultValue.BoolValue)
		} else if item.ItemType == ConfigItemTypeTriState {
			assert.Equal(t, item.TriStateDefault, defaultValue.TriStateValue)
		} else if item.ItemType == ConfigItemTypeString {
			assert.Equal(t, item.StringDefault, defaultValue.StrValue)
		}
	}

}

func TestAddIntItem(t *testing.T) {
	specMap := ConfigItemSpecMap{}
	specMap.GlobalSettings = make(map[GlobalSettingKey]ConfigItemSpec)
	testMatrix := map[string]struct {
		key         GlobalSettingKey
		defaultInt  uint32
		min         uint32
		max         uint32
		expectedVal uint32
	}{
		"Within Constraints": {
			key:         MintimeUpdateSuccess,
			defaultInt:  90,
			min:         0,
			max:         150,
			expectedVal: 90,
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		(&specMap).AddIntItem(test.key, test.defaultInt, test.min, test.max)
		assert.Equal(t, test.expectedVal, specMap.GlobalSettings[test.key].IntDefault)
	}
}
func TestAddBoolItem(t *testing.T) {
	specMap := ConfigItemSpecMap{}
	specMap.GlobalSettings = make(map[GlobalSettingKey]ConfigItemSpec)
	testMatrix := map[string]struct {
		key         GlobalSettingKey
		defaultBool bool
		expectedVal bool
	}{
		"Test True": {
			key:         MintimeUpdateSuccess,
			defaultBool: true,
			expectedVal: true,
		},
		"Test False": {
			key:         MetricInterval,
			defaultBool: false,
			expectedVal: false,
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		(&specMap).AddBoolItem(test.key, test.defaultBool)
		assert.Equal(t, test.expectedVal, specMap.GlobalSettings[test.key].BoolDefault)
	}
}
func TestAddTriStateItem(t *testing.T) {
	specMap := ConfigItemSpecMap{}
	specMap.GlobalSettings = make(map[GlobalSettingKey]ConfigItemSpec)
	testMatrix := map[string]struct {
		key             GlobalSettingKey
		defaultTristate TriState
		expectedVal     TriState
	}{
		"Test None": {
			key:             ConfigInterval,
			defaultTristate: TS_NONE,
			expectedVal:     TS_NONE,
		},
		"Test Enabled": {
			key:             MetricInterval,
			defaultTristate: TS_ENABLED,
			expectedVal:     TS_ENABLED,
		},
		"Test Disabled": {
			key:             MintimeUpdateSuccess,
			defaultTristate: TS_DISABLED,
			expectedVal:     TS_DISABLED,
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		(&specMap).AddTriStateItem(test.key, test.defaultTristate)
		assert.Equal(t, test.expectedVal, specMap.GlobalSettings[test.key].TriStateDefault)
	}
}

func TestAddStringItem(t *testing.T) {
	specMap := ConfigItemSpecMap{}
	specMap.GlobalSettings = make(map[GlobalSettingKey]ConfigItemSpec)
	testMatrix := map[string]struct {
		key           GlobalSettingKey
		defaultString string
		expectedVal   string
	}{
		"Test None": {
			key:           ConfigInterval,
			defaultString: "info",
			expectedVal:   "info",
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s", testname)
		(&specMap).AddStringItem(test.key, test.defaultString, validateLogLevel)
		assert.Equal(t, test.expectedVal, specMap.GlobalSettings[test.key].StringDefault)
	}
}

func TestCronValidator(t *testing.T) {
	valid := []string{
		"",                        // empty disables the feature
		"0 0 * * *",               // daily midnight
		"0 */6 * * *",             // every 6 hours
		"*/5 * * * *",             // every 5 minutes
		"0 0 1 1 *",               // once a year
		"0 0 * * 0",               // every Sunday
		"59 23 31 12 7",           // max valid value per field
		"0-59 0-23 1-31 1-12 0-7", // full ranges
	}
	invalid := []string{
		"@daily",         // named form
		"@hourly",        // named form
		"*/5 * * * * *",  // 6 fields
		"* *",            // too few fields
		"0 0 * * ?",      // Quartz wildcard
		"0 0 * * L",      // Quartz last-day modifier
		"not a cron",     // free text
		"60 * * * *",     // minute out of range
		"* 24 * * *",     // hour out of range
		"* * 0 * *",      // day-of-month below minimum
		"* * 32 * *",     // day-of-month above maximum
		"* * * 0 *",      // month below minimum
		"* * * 13 *",     // month above maximum
		"* * * * 8",      // day-of-week out of range
		"99 99 99 99 99", // all fields out of range
	}
	for _, s := range valid {
		if err := cronValidator(s); err != nil {
			t.Errorf("cronValidator(%q) returned unexpected error: %v", s, err)
		}
	}
	for _, s := range invalid {
		if err := cronValidator(s); err == nil {
			t.Errorf("cronValidator(%q) expected error but got nil", s)
		}
	}
}

func TestNewConfigItemSpecMap(t *testing.T) {
	// logrus.SetLevel(logrus.TraceLevel)
	specMap := NewConfigItemSpecMap()

	// Verify none of the Global key have agent as prefix
	for key, itemSpec := range specMap.GlobalSettings {
		if strings.HasPrefix(string(key), "agent") {
			t.Errorf("TestNewConfigItemSpecMap FAILED. Global setting keys "+
				"cannot have prefix 'agent'. Keys starting with 'agent' are "+
				"agent specific settings. Wrong Key: %s, ItemSpec: %+v",
				key, itemSpec)
		}
	}

	// Check all expected keys present in SpecMap
	gsKeys := []GlobalSettingKey{
		// Int Items
		ConfigInterval,
		CertInterval,
		MetricInterval,
		HardwareHealthInterval,
		DevInfoInterval,
		LocationCloudInterval,
		LocationAppInterval,
		NTPSourcesInterval,
		DiskScanMetricInterval,
		ResetIfCloudGoneTime,
		FallbackIfCloudGoneTime,
		MintimeUpdateSuccess,
		VdiskGCTime,
		DeferContentDelete,
		DownloadRetryTime,
		DownloadStalledTime,
		DomainBootRetryTime,
		NetworkGeoRedoTime,
		NetworkGeoRetryTime,
		NetworkTestDuration,
		NetworkTestInterval,
		NetworkTestFailInterval,
		NetworkTestBetterInterval,
		NetworkTestTimeout,
		NetworkSendTimeout,
		NetworkDialTimeout,
		Dom0MinDiskUsagePercent,
		AppContainerStatsInterval,
		VaultReadyCutOffTime,
		VaultTrimMaxSecs,
		VaultTrimCron,
		VaultTrimCreditMarginPercent,
		ZFSPoolTrimCron,
		ZFSPoolTrimRate,
		Dom0DiskUsageMaxBytes,
		StorageZfsReserved,
		ForceFallbackCounter,
		LogRemainToSendMBytes,
		DownloadMaxPortCost,
		BlobDownloadMaxRetries,
		VolumemgrWorkerPoolSize,
		DownloaderTransportHandlers,
		KubernetesDrainTimeout,
		DrainSkipK8sAPINotReachableTimeout,
		KubernetesDrainAllNodesConfigMultiple,
		KubernetesDrainQuorumWaitTimeout,
		// Bool Items
		UsbAccess,
		VgaAccess,
		ConsoleAccess,
		VncShimVMAccess,
		AllowAppVnc,
		GOGCMemoryLimitInBytes,
		GOGCPercent,
		GOGCForcedIntervalInSec,
		GOGCForcedGrowthMemInMiB,
		GOGCForcedGrowthMemPerc,
		EveMemoryLimitInBytes,
		EveMemoryLimitInMiB,
		VmmMemoryLimitInMiB,
		IgnoreMemoryCheckForApps,
		IgnoreDiskCheckForApps,
		AllowLogFastupload,
		EnableARPSnoop,
		AppAllowAnySourceAddr,
		WwanQueryVisibleProviders,
		WwanModemRecoveryWatchdog,
		WwanModemRecoveryReloadDrivers,
		WwanModemRecoveryRestartModemManager,
		NetworkLocalLegacyMACAddress,
		MemoryMonitorEnabled,
		InternalMemoryMonitorStoreEnabled,
		InternalMemoryMonitorAnalyzeEnabled,
		LonghornDiskReservedGB,
		// TriState Items
		NetworkFallbackAnyEth,
		MaintenanceMode,
		AirGapMode,
		// String Items
		SSHAuthorizedKeys,
		DefaultLogLevel,
		DefaultRemoteLogLevel,
		SyslogRemoteLogLevel,
		SyslogLogLevel,
		KernelRemoteLogLevel,
		KernelLogLevel,
		FmlCustomResolution,
		EdgeviewPublicKeys,
		LogDedupWindowSize,
		LogFilenamesToCount,
		LogFilenamesToFilter,
		VectorEnabled,
		VectorConfig,
		DisableDHCPAllOnesNetMask,
		ProcessCloudInitMultiPart,
		NetDumpEnable,
		NetDumpTopicMaxCount,
		NetDumpTopicPreOnboardInterval,
		NetDumpTopicPostOnboardInterval,
		NetDumpDownloaderPCAP,
		NetDumpDownloaderHTTPWithFieldValue,
		GoroutineLeakDetectionThreshold,
		GoroutineLeakDetectionCheckIntervalMinutes,
		GoroutineLeakDetectionCheckWindowMinutes,
		GoroutineLeakDetectionKeepStatsHours,
		GoroutineLeakDetectionCooldownMinutes,
		TUIMonitorLogLevel,
		MsrvPrometheusMetricsRequestPerSecond,
		MsrvPrometheusMetricsBurst,
		MsrvPrometheusMetricsIdleTimeoutSeconds,
		ARPSnoopIPExpiry,
		DiagProbeRemoteHTTPEndpoint,
		DiagProbeRemoteHTTPSEndpoint,
		EnableTCPMSSClamping,
		K3sConfigOverride,
		AppBootOrder,
		K3sVersionOverride,
		SCEPRetryInterval,
		PnacDHCPReacquireMaxRetries,
		DHCPEnableVendorClassID,
		LpsProfileInterval,
		LpsRadioInterval,
		LpsAppInfoInterval,
		LpsDevInfoInterval,
		LpsNetworkInterval,
		LpsAppBootInfoInterval,
		IGPUGOPFile,
		EnableEFIDebug,
		KubernetesVmiDescheduleEvents,
		KubernetesVmiDeschedulePeriodicSettle,
		DnidOutageThresholdForUsage,
		LonghornSnapshotCron,
		DataStoreAllowInsecureAuth,
		LonghornNodeDrainPolicy,
		QemuProcessCore,
		QemuGuestCore,
		QemuProcessCoreGuestRAM,
		QemuPauseOnCrash,
		QemuTraceEvents,
		QemuGdb,
		QemuIgpuNoMmap,
	}
	if len(specMap.GlobalSettings) != len(gsKeys) {
		t.Errorf("GlobalSettings has more (%d) than expected keys (%d)",
			len(specMap.GlobalSettings), len(gsKeys))
	}
	for _, key := range gsKeys {
		_, ok := specMap.GlobalSettings[key]
		if !ok {
			t.Errorf("Key %s not present in SpecMap.GlobalSettings", key)
		}
	}

	// Check all expected AgentSettingKeys present in SpecMap
	asKeys := []AgentSettingKey{
		LogLevel,
		RemoteLogLevel,
	}
	if len(specMap.AgentSettings) != len(asKeys) {
		t.Errorf("AgentSettings has more (%d) than expected keys (%d)",
			len(specMap.AgentSettings), len(asKeys))
	}
	for _, key := range asKeys {
		_, ok := specMap.AgentSettings[key]
		if !ok {
			t.Errorf("Key %s not present in SpecMap.GlobalSettings", key)
		}
	}

}

type configItemStruct struct {
	key   string
	value string
}

type parseItemTestEntry struct {
	item          configItemStruct
	itemType      ConfigItemType
	expectError   bool
	expectedValue string
	oldValue      string
}

func (testPtr *parseItemTestEntry) configItemValue(
	oldVal bool) ConfigItemValue {
	if !oldVal {
		if testPtr.expectError && testPtr.expectedValue == "" {
			// Not expecting a Value. Return Empty Val
			return ConfigItemValue{}
		}
	}
	val := ConfigItemValue{
		Key:      testPtr.item.key,
		ItemType: testPtr.itemType,
	}

	var valueStr string
	if oldVal {
		valueStr = testPtr.oldValue
	} else if testPtr.expectedValue == "" {
		// Expected Value not specified. Use Configured Value
		valueStr = testPtr.item.value
	} else {
		valueStr = testPtr.expectedValue
	}

	switch testPtr.itemType {
	case ConfigItemTypeBool:
		val.BoolValue, _ = strconv.ParseBool(valueStr)
	case ConfigItemTypeInt:
		intVal, _ := strconv.ParseUint(valueStr, 10, 32)
		val.IntValue = uint32(intVal)
	case ConfigItemTypeString:
		val.StrValue = valueStr
	case ConfigItemTypeTriState:
		val.TriStateValue, _ = ParseTriState(valueStr)
	default:
		logrus.Fatalf("Invalid inteType %d in testPtr %+v",
			testPtr.itemType, *testPtr)
	}
	return val
}

// Verify Expected value is same as Actual value - both returned
//
//	value as well as one in newGlobalConfig
func (testPtr *parseItemTestEntry) verifyEntry(t *testing.T, testname string,
	newGlobalConfig *ConfigItemValueMap, val ConfigItemValue) {
	// Verify Expected value is same as Actual value - both returned
	//  value as well as one in newGlobalConfig
	gsKey := GlobalSettingKey(testPtr.item.key)
	expectedItemVal := testPtr.configItemValue(false)
	msg := fmt.Sprintf("ExpectedValue (%+v) != Actual Value (%+v)",
		expectedItemVal, val)
	assert.Equal(t, expectedItemVal, val, msg)
	if expectedItemVal.ItemType != ConfigItemTypeInvalid {
		val = newGlobalConfig.globalConfigItemValue(gsKey)
		msg = fmt.Sprintf("ExpectedValue (%+v) != Actual Value (%+v)",
			expectedItemVal, val)
		assert.Equal(t, expectedItemVal, val, msg)
	}
}

func TestParseGlobalItem(t *testing.T) {
	// logrus.SetLevel(logrus.TraceLevel)
	specMap := NewConfigItemSpecMap()
	testMatrix := map[string]parseItemTestEntry{
		"Global String Setting": {
			item: configItemStruct{
				key:   string(DefaultLogLevel),
				value: "warn",
			},
			itemType: ConfigItemTypeString,
		},
		"Global Int Setting": {
			item: configItemStruct{
				key:   string(ConfigInterval),
				value: "10",
			},
			itemType: ConfigItemTypeInt,
		},
		"Global Bool Setting": {
			item: configItemStruct{
				key:   string(UsbAccess),
				value: "false",
			},
			itemType: ConfigItemTypeBool,
		},
		"Global Tristate Setting": {
			item: configItemStruct{
				key:   string(NetworkFallbackAnyEth),
				value: "none",
			},
			itemType: ConfigItemTypeTriState,
		},
		"Global Setting - Unknown Key": {
			item: configItemStruct{
				key:   "UnknownKey",
				value: "10",
			},
			expectError: true,
		},
		"Global Setting - Invalid int Value - Retain Old Value": {
			item: configItemStruct{
				key:   string(ConfigInterval),
				value: "0",
			},
			itemType:      ConfigItemTypeInt,
			expectError:   true,
			expectedValue: "10",
			oldValue:      "10",
		},
		"Global Setting - Invalid int Value Parse Error - Retain Old Value": {
			item: configItemStruct{
				key:   string(ConfigInterval),
				value: "0abc",
			},
			itemType:      ConfigItemTypeInt,
			expectError:   true,
			expectedValue: "20",
			oldValue:      "20",
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s, test: %+v", testname, test)
		newGlobalConfig := DefaultConfigItemValueMap()
		oldGlobalConfig := DefaultConfigItemValueMap()
		if test.oldValue != "" {
			// Set old value in globalConfig
			oldGlobalConfig.GlobalSettings[GlobalSettingKey(test.item.key)] =
				test.configItemValue(true)
		}
		val, err := specMap.ParseItem(newGlobalConfig, oldGlobalConfig,
			test.item.key, test.item.value)
		if test.expectError {
			msg := fmt.Sprintf("Expecting Error, Didn't get one. "+
				"testname: %s, test: %+v", testname, test)
			assert.NotEqual(t, err, nil, msg)

			test.verifyEntry(t, testname, newGlobalConfig, val)
		} else {
			msg := fmt.Sprintf("Unexpected Error. testname: %s, test: %+v, "+
				"err: %s", testname, test, err)
			assert.Equal(t, err, nil, msg)
			test.verifyEntry(t, testname, newGlobalConfig, val)
		}
	}
}

// Test ParseItem for Agent Settings
//
//	Verify both new and Legacy settings are parsed correctly
//	Verify Unknown settings ( New and Legacy ) are rejected
//	Verify Invalid Values for known settings are rejected and old value retained
func TestParseAgentItem(t *testing.T) {
	// logrus.SetLevel(logrus.TraceLevel)
	specMap := NewConfigItemSpecMap()

	testMatrix := map[string]parseItemTestEntry{
		"Agent Setting LogLevel New": {
			item: configItemStruct{
				key:   "agent.zedagent.debug.loglevel",
				value: "fatal",
			},
		},
		"Agent Setting Legacy LogLevel": {
			item: configItemStruct{
				key:   "debug.zedrouter.loglevel",
				value: "panic",
			},
		},
		"Agent Setting Remote Loglevel": {
			item: configItemStruct{
				key:   "agent.nim.debug.remote.loglevel",
				value: "error",
			},
		},
		"Agent Setting Legacy Remote LogLevel": {
			item: configItemStruct{
				key:   "debug.domainmgr.remote.loglevel",
				value: "warn",
			},
		},
		// Error Cases for Agent Settings
		"Agent Setting Legacy - UnknownOldSetting": {
			item: configItemStruct{
				key:   "debug.nodeagent.UnknownOldSetting",
				value: "none",
			},
			expectError: true,
		},
		"Agent Setting - UnknownSetting": {
			item: configItemStruct{
				key:   "agent.ledmanager.UnknownOldSetting",
				value: "none",
			},
			expectError: true,
		},
		"Agent Setting - Invalid Value - Old Value should be retained": {
			item: configItemStruct{
				key:   "agent.downloader.debug.loglevel",
				value: "BadValue",
			},
			expectError:   true,
			expectedValue: "panic",
			oldValue:      "panic",
		},
	}
	for testname, test := range testMatrix {
		t.Logf("Running test case %s - key:%s, value: %s",
			testname, test.item.key, test.item.value)
		// oldGlobalConfig is used as the Current Setting. In case of
		// invalid values, values from this ar retained.
		oldGlobalConfig := DefaultConfigItemValueMap()
		if test.oldValue != "" {
			agentName, asKey, err := parseAgentSettingKey(test.item.key)
			if err != nil {
				logrus.Fatalf("Invalid Agent Key. Key: %s, err: %s",
					test.item.key, err)
			}
			// Set old value in globalConfig
			itemVal := ConfigItemValue{
				Key:      test.item.key,
				ItemType: ConfigItemTypeString,
				StrValue: test.oldValue,
			}
			oldGlobalConfig.setAgentSettingValue(agentName, asKey, itemVal)
		}
		agentName, asKey, err := parseAgentSettingKey(test.item.key)
		if err != nil {
			logrus.Fatalf("Unexpected Error in parsing key(%s). err: %s",
				test.item.key, err)
		}
		newGlobalConfig := DefaultConfigItemValueMap()
		itemVal, err := specMap.ParseItem(newGlobalConfig, oldGlobalConfig,
			test.item.key, test.item.value)
		if test.expectError {
			// Verify Error Cases
			if err == nil {
				t.Fatalf("TEST FAILED: %s - Expected Error. But did not get one",
					testname)
			} else {
				logrus.Debugf("Test %s - received Error as expected: %s",
					testname, err)
				if test.oldValue != "" {
					// Value Error. Verify the Old value has been retained
					// Verify Returned value is the expected Value
					assert.Equal(t, test.expectedValue, itemVal.StringValue())
					// Verify the value has been set in newGlobalConfig
					assert.Equal(t, test.expectedValue,
						newGlobalConfig.AgentSettingStringValue(agentName,
							asKey))
				}
			}
		} else {
			if err == nil {
				// Verify Returned value is the expected Value
				expectedVal := test.expectedValue
				if expectedVal == "" {
					expectedVal = test.item.value
				}
				assert.Equal(t, expectedVal, itemVal.StringValue())
				// Verify the value has been set in newGlobalConfig
				assert.Equal(t, expectedVal,
					newGlobalConfig.AgentSettingStringValue(agentName, asKey))
			} else {
				t.Fatalf("TEST FAILED: %s - Unexpected Error from parseItem. "+
					"Key: %s, value: %s, Err: %s",
					testname, test.item.key, test.item.value, err)

			}
		}
	}
}

func TestAgentSettingStringValue(t *testing.T) {
	valueMap := DefaultConfigItemValueMap()
	valueMap.SetAgentSettingStringValue("zedagent", LogLevel, "info")
	valueMap.SetAgentSettingStringValue("zedagent", RemoteLogLevel, "info")
	assert.Equal(t, "info", valueMap.AgentSettingStringValue("zedagent", LogLevel))
	assert.Equal(t, "info", valueMap.AgentSettingStringValue(
		"zedagent", RemoteLogLevel))

}

func TestGlobalValue(t *testing.T) {
	valueMap := DefaultConfigItemValueMap()
	for key, val := range valueMap.GlobalSettings {
		if val.ItemType == ConfigItemTypeInt {
			assert.Equal(t, valueMap.GlobalSettings[key].IntValue, valueMap.GlobalValueInt(key))
		} else if val.ItemType == ConfigItemTypeBool {
			assert.Equal(t, valueMap.GlobalSettings[key].BoolValue, valueMap.GlobalValueBool(key))
		} else if val.ItemType == ConfigItemTypeTriState {
			assert.Equal(t, valueMap.GlobalSettings[key].TriStateValue, valueMap.GlobalValueTriState(key))
		} else if val.ItemType == ConfigItemTypeString {
			assert.Equal(t, valueMap.GlobalSettings[key].StrValue, valueMap.GlobalValueString(key))
		}
	}
}

func TestDelAgentValue(t *testing.T) {
	valueMap := DefaultConfigItemValueMap()
	valueMap.SetAgentSettingStringValue("zedagent", LogLevel, "info")
	valueMap.SetAgentSettingStringValue("zedagent", RemoteLogLevel, "info")
	valueMap.DelAgentValue(LogLevel, "zedagent")
	valueMap.DelAgentValue(RemoteLogLevel, "zedagent")
	assert.Equal(t, "", valueMap.AgentSettingStringValue("zedagent", LogLevel))
	assert.Equal(t, "", valueMap.AgentSettingStringValue("zedagent", RemoteLogLevel))
}
func TestSetGlobalValue(t *testing.T) {
	valueMap := DefaultConfigItemValueMap()
	valueMap.SetGlobalValueInt(ConfigInterval, uint32(10))
	valueMap.SetGlobalValueBool(UsbAccess, true)
	valueMap.SetGlobalValueTriState(FallbackIfCloudGoneTime, TS_DISABLED)
	valueMap.SetGlobalValueString(SSHAuthorizedKeys, "hola amigo")
	assert.Equal(t, uint32(10), valueMap.GlobalValueInt(ConfigInterval))
	assert.Equal(t, true, valueMap.GlobalValueBool(UsbAccess))
	assert.Equal(t, TS_DISABLED, valueMap.GlobalValueTriState(FallbackIfCloudGoneTime))
	assert.Equal(t, "hola amigo", valueMap.GlobalValueString(SSHAuthorizedKeys))
}

func TestValidateBootOrder(t *testing.T) {
	testCases := []struct {
		name        string
		bootOrder   string
		expectError bool
	}{
		{
			name:        "Empty string (default)",
			bootOrder:   "",
			expectError: false,
		},
		{
			name:        "USB boot order",
			bootOrder:   "usb",
			expectError: false,
		},
		{
			name:        "NoUSB boot order",
			bootOrder:   "nousb",
			expectError: false,
		},
		{
			name:        "Invalid boot order - random string",
			bootOrder:   "invalid",
			expectError: true,
		},
		{
			name:        "Invalid boot order - uppercase USB",
			bootOrder:   "USB",
			expectError: true,
		},
		{
			name:        "Invalid boot order - uppercase NOUSB",
			bootOrder:   "NOUSB",
			expectError: true,
		},
		{
			name:        "Invalid boot order - mixed case",
			bootOrder:   "Usb",
			expectError: true,
		},
		{
			name:        "Invalid boot order - with spaces",
			bootOrder:   " usb",
			expectError: true,
		},
		{
			name:        "Invalid boot order - disk",
			bootOrder:   "disk",
			expectError: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBootOrder(tc.bootOrder)
			if tc.expectError {
				assert.NotNil(t, err, "Expected error for boot order: %s", tc.bootOrder)
				assert.Contains(t, err.Error(), "validateBootOrder")
			} else {
				assert.Nil(t, err, "Unexpected error for boot order: %s", tc.bootOrder)
			}
		})
	}
}

func TestAppBootOrderConfigItem(t *testing.T) {
	specMap := NewConfigItemSpecMap()

	// Verify AppBootOrder is registered in the spec map
	spec, exists := specMap.GlobalSettings[AppBootOrder]
	assert.True(t, exists, "AppBootOrder should be registered in GlobalSettings")
	assert.Equal(t, ConfigItemTypeString, spec.ItemType, "AppBootOrder should be a string type")
	assert.Equal(t, "", spec.StringDefault, "AppBootOrder default should be empty string")

	// Test parsing valid values
	testCases := []struct {
		name        string
		value       string
		expectError bool
	}{
		{"empty value", "", false},
		{"usb value", "usb", false},
		{"nousb value", "nousb", false},
		{"invalid value", "invalid", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			newConfig := DefaultConfigItemValueMap()
			oldConfig := DefaultConfigItemValueMap()
			_, err := specMap.ParseItem(newConfig, oldConfig, string(AppBootOrder), tc.value)
			if tc.expectError {
				assert.NotNil(t, err, "Expected error for value: %s", tc.value)
			} else {
				assert.Nil(t, err, "Unexpected error for value: %s", tc.value)
				assert.Equal(t, tc.value, newConfig.GlobalValueString(AppBootOrder))
			}
		})
	}
}

func TestAppBootOrderRetainsOldValueOnError(t *testing.T) {
	specMap := NewConfigItemSpecMap()

	// Set up old config with a valid boot order
	oldConfig := DefaultConfigItemValueMap()
	oldConfig.SetGlobalValueString(AppBootOrder, "usb")

	// Try to parse an invalid value
	newConfig := DefaultConfigItemValueMap()
	_, err := specMap.ParseItem(newConfig, oldConfig, string(AppBootOrder), "invalid")

	// Should fail and retain old value
	assert.NotNil(t, err, "Expected error for invalid boot order")
	assert.Equal(t, "usb", newConfig.GlobalValueString(AppBootOrder),
		"Should retain old value 'usb' when new value is invalid")
}

// GlobalStatus setItemValue* helpers via UpdateItemValuesFromGlobalConfig

func TestGlobalStatusSetItemValues(t *testing.T) {
	gs := NewGlobalStatus()
	// Prime with a key so setItemValue doesn't panic
	gs.ConfigItems["testkey"] = ConfigItemStatus{}

	gs.setItemValueInt("testkey", 42)
	assert.Equal(t, "42", gs.ConfigItems["testkey"].Value)

	gs.setItemValueBool("testkey", true)
	assert.Equal(t, "true", gs.ConfigItems["testkey"].Value)

	gs.setItemValueTriState("testkey", TS_ENABLED)
	assert.Equal(t, FormatTriState(TS_ENABLED), gs.ConfigItems["testkey"].Value)
}

func TestUpdateItemValuesFromGlobalConfig(t *testing.T) {
	gs := NewGlobalStatus()
	// Pre-populate keys for all global settings we'll import
	for key := range DefaultConfigItemValueMap().GlobalSettings {
		gs.ConfigItems[string(key)] = ConfigItemStatus{}
	}

	gc := DefaultConfigItemValueMap()
	gc.SetGlobalValueInt(ConfigInterval, 99)
	gc.SetGlobalValueBool(UsbAccess, false)

	gs.UpdateItemValuesFromGlobalConfig(*gc)

	assert.Equal(t, "99", gs.ConfigItems[string(ConfigInterval)].Value)
	assert.Equal(t, "false", gs.ConfigItems[string(UsbAccess)].Value)
}

// ConfigItemValueMap.ResetGlobalValue

func TestResetGlobalValue(t *testing.T) {
	specMap := NewConfigItemSpecMap()
	defaultVal := specMap.GlobalSettings[ConfigInterval].DefaultValue()

	cfg := DefaultConfigItemValueMap()
	cfg.SetGlobalValueInt(ConfigInterval, 9999)
	assert.Equal(t, uint32(9999), cfg.GlobalValueInt(ConfigInterval))

	cfg.ResetGlobalValue(ConfigInterval)
	assert.Equal(t, defaultVal.IntValue, cfg.GlobalValueInt(ConfigInterval))
}

// ConfigItemValueMap.UpdateItemValues

func TestUpdateItemValues(t *testing.T) {
	dst := DefaultConfigItemValueMap()
	src := NewConfigItemValueMap()
	src.SetGlobalValueInt(ConfigInterval, 123)
	src.SetAgentSettingStringValue("agent1", LogLevel, "debug")

	dst.UpdateItemValues(src)

	assert.Equal(t, uint32(123), dst.GlobalValueInt(ConfigInterval))
	assert.Equal(t, "debug", dst.AgentSettingStringValue("agent1", LogLevel))
}

// agentSettingKeyFromLegacyKey

func TestAgentSettingKeyFromLegacyKey(t *testing.T) {
	// Legacy format: "debug.<agentname>.<setting>"
	result := agentSettingKeyFromLegacyKey("debug.zedagent.loglevel")
	assert.Equal(t, "debug.loglevel", result)

	// Too few components
	result = agentSettingKeyFromLegacyKey("debug.zedagent")
	assert.Equal(t, "", result)

	// With sub-settings
	result = agentSettingKeyFromLegacyKey("debug.nim.remote.loglevel")
	assert.Equal(t, "debug.remote.loglevel", result)
}

// makeSemverValidator

func TestMakeSemverValidator(t *testing.T) {
	validator := makeSemverValidator("", nil)

	// Empty string always valid
	assert.NoError(t, validator(""))

	// Valid semver
	assert.NoError(t, validator("1.2.3"))

	// Invalid semver
	assert.Error(t, validator("not-a-version"))
}

func TestMakeSemverValidatorWithConstraint(t *testing.T) {
	validator := makeSemverValidator("", []string{">=1.0.0"})

	assert.NoError(t, validator("2.0.0"))
	assert.Error(t, validator("0.9.0"))
}

func TestMakeSemverValidatorWithMetadataPrefix(t *testing.T) {
	validator := makeSemverValidator("k3s", nil)

	assert.NoError(t, validator(""))
	assert.NoError(t, validator("1.28.0+k3s1"))
	assert.Error(t, validator("1.28.0+other"))
	assert.Error(t, validator("1.28.0")) // no metadata
}

func TestMakeSemverValidatorInvalidConstraint(t *testing.T) {
	// An invalid constraint string causes NewConstraint to fail → covers return err
	validator := makeSemverValidator("", []string{"!invalid-constraint-@@"})
	assert.Error(t, validator("1.0.0"))
}

// SenderStatus.String

func TestSenderStatusString(t *testing.T) {
	cases := []struct {
		status SenderStatus
		want   string
	}{
		{SenderStatusNone, "SenderStatusNone"},
		{SenderStatusRefused, "SenderStatusRefused"},
		{SenderStatusUpgrade, "SenderStatusUpgrade"},
		{SenderStatusCertInvalid, "SenderStatusCertInvalid"},
		{SenderStatusCertMiss, "SenderStatusCertMiss"},
		{SenderStatusSignVerifyFail, "SenderStatusSignVerifyFail"},
		{SenderStatusAlgoFail, "SenderStatusAlgoFail"},
		{SenderStatusHashSizeError, "SenderStatusHashSizeError"},
		{SenderStatusCertUnknownAuthority, "SenderStatusCertUnknownAuthority"},
		{SenderStatusCertUnknownAuthorityProxy, "SenderStatusCertUnknownAuthorityProxy"},
		{SenderStatusNotFound, "SenderStatusNotFound"},
		{SenderStatusForbidden, "SenderStatusForbidden"},
		{SenderStatusFailed, "SenderStatusFailed"},
		{SenderStatusDebug, "SenderStatusDebug"},
		{SenderStatus(99), fmt.Sprintf("Unknown status %d", 99)},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, tc.status.String())
	}
}

// GetDiagRemoteEndpointURLs

func TestGetDiagRemoteEndpointURLs(t *testing.T) {
	log := base.NewSourceLogObject(logrus.StandardLogger(), "test", 0) //nolint:staticcheck

	// nil gcp → nil result
	assert.Nil(t, GetDiagRemoteEndpointURLs(log, nil))

	// Both endpoints explicitly set
	gcp := &ConfigItemValueMap{}
	gcp.SetGlobalValueString(DiagProbeRemoteHTTPEndpoint, "example.com/health")
	gcp.SetGlobalValueString(DiagProbeRemoteHTTPSEndpoint, "example.com/secure")
	urls := GetDiagRemoteEndpointURLs(log, gcp)
	require.Len(t, urls, 2)
	assert.Equal(t, "http", urls[0].Scheme)
	assert.Equal(t, "https", urls[1].Scheme)

	// HTTP set, HTTPS explicitly cleared to empty (skipped by the function)
	gcp2 := &ConfigItemValueMap{}
	gcp2.SetGlobalValueString(DiagProbeRemoteHTTPEndpoint, "check.example.com")
	gcp2.SetGlobalValueString(DiagProbeRemoteHTTPSEndpoint, "")
	urls2 := GetDiagRemoteEndpointURLs(log, gcp2)
	require.Len(t, urls2, 1)
	assert.Equal(t, "http", urls2[0].Scheme)

	// Both endpoints empty → empty result
	gcp3 := &ConfigItemValueMap{}
	gcp3.SetGlobalValueString(DiagProbeRemoteHTTPEndpoint, "")
	gcp3.SetGlobalValueString(DiagProbeRemoteHTTPSEndpoint, "")
	urls3 := GetDiagRemoteEndpointURLs(log, gcp3)
	assert.Len(t, urls3, 0)
}

// globalConfigItemValue — spec-default path (key not in map, falls back to spec)

func TestGlobalConfigItemValueSpecDefault(t *testing.T) {
	// Empty map: key not in GlobalSettings, should fall through to spec default
	gcp := &ConfigItemValueMap{}
	// SSHAuthorizedKeys is a registered string key with default ""
	val := gcp.GlobalValueString(SSHAuthorizedKeys)
	specMap := NewConfigItemSpecMap()
	spec := specMap.GlobalSettings[SSHAuthorizedKeys]
	assert.Equal(t, spec.StringDefault, val)
}

// SetGlobalValueBool/Int/TriState — nil GlobalSettings initialization branch

func TestSetGlobalValueNilInit(t *testing.T) {
	// Use a bare ConfigItemValueMap so GlobalSettings is nil
	var gcp ConfigItemValueMap

	gcp.SetGlobalValueBool(UsbAccess, true)
	assert.NotNil(t, gcp.GlobalSettings)
	assert.True(t, gcp.GlobalValueBool(UsbAccess))

	var gcp2 ConfigItemValueMap
	gcp2.SetGlobalValueInt(ConfigInterval, 42)
	assert.Equal(t, uint32(42), gcp2.GlobalValueInt(ConfigInterval))

	var gcp3 ConfigItemValueMap
	gcp3.SetGlobalValueTriState(FallbackIfCloudGoneTime, TS_ENABLED)
	assert.Equal(t, TS_ENABLED, gcp3.GlobalValueTriState(FallbackIfCloudGoneTime))
}

// Validator error branches — exercised via ConfigItemSpec.StringValidator

func TestValidatorErrorBranches(t *testing.T) {
	specMap := NewConfigItemSpecMap()

	// validateLogLevel: "none" and "all" hit the non-default switch branch
	logLevelSpec := specMap.GlobalSettings[DefaultLogLevel]
	assert.NoError(t, logLevelSpec.StringValidator("none"))
	assert.NoError(t, logLevelSpec.StringValidator("all"))
	// Invalid level hits logrus.ParseLevel error path
	assert.Error(t, logLevelSpec.StringValidator("badlevel"))

	// validateSyslogKernelLevel: invalid level hits error return
	syslogSpec := specMap.GlobalSettings[SyslogLogLevel]
	assert.Error(t, syslogSpec.StringValidator("not-a-syslog-level"))

	// base64Validator: invalid base64 hits error return
	vectorSpec := specMap.GlobalSettings[VectorConfig]
	assert.Error(t, vectorSpec.StringValidator("not-valid-base64!!!"))
	assert.NoError(t, vectorSpec.StringValidator(""))

	// makeURLValidator: IP-address rejected when allowIP=false (HTTPS uses allowIP=false)
	httpsSpec := specMap.GlobalSettings[DiagProbeRemoteHTTPSEndpoint]
	assert.Error(t, httpsSpec.StringValidator("192.168.1.1"))
	// makeURLValidator: wrong scheme (HTTP spec expects "http", reject "https://...")
	httpSpec := specMap.GlobalSettings[DiagProbeRemoteHTTPEndpoint]
	assert.Error(t, httpSpec.StringValidator("https://example.com"))
}

// ConfigItemValue.StringValue — default (unknown type) branch
func TestConfigItemValueStringValueDefault(t *testing.T) {
	val := ConfigItemValue{ItemType: ConfigItemType(99)}
	assert.Equal(t, "UnknownType(99)", val.StringValue())
}

// DelAgentValue — non-existent agent (if !ok early return branch)
func TestDelAgentValueNonExistentAgent(t *testing.T) {
	valueMap := DefaultConfigItemValueMap()
	// Calling Del on an agent that has no settings is a no-op
	valueMap.DelAgentValue(LogLevel, "nosuchagent")
	assert.Equal(t, "", valueMap.AgentSettingStringValue("nosuchagent", LogLevel))
}

// ParseItem — global parse error with no existing old value (default value path)
func TestParseItemGlobalErrorNoOldValue(t *testing.T) {
	specMap := NewConfigItemSpecMap()
	newCfg := DefaultConfigItemValueMap()
	// Use an empty old config so the key is not in GlobalSettings
	oldCfg := NewConfigItemValueMap()
	// "0" is out of range for ConfigInterval (min=5) → parse error, no old value
	val, err := specMap.ParseItem(newCfg, oldCfg, string(ConfigInterval), "0")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "No Existing Value Found")
	// Should fall back to spec default
	spec := specMap.GlobalSettings[ConfigInterval]
	assert.Equal(t, spec.IntDefault, val.IntValue)
}

// agentConfigItemValue — agent present but specific key absent (middle path)
func TestAgentConfigItemValueKeyNotFound(t *testing.T) {
	valueMap := NewConfigItemValueMap()
	// Set only LogLevel for "testagent"; RemoteLogLevel is absent
	valueMap.SetAgentSettingStringValue("testagent", LogLevel, "debug")
	// Requesting RemoteLogLevel for same agent → agent found, key not found
	assert.Equal(t, "", valueMap.AgentSettingStringValue("testagent", RemoteLogLevel))
}

// parseAgentItem — parse error with no old agent value (default value path)
func TestParseAgentItemErrorNoOldValue(t *testing.T) {
	specMap := NewConfigItemSpecMap()
	newCfg := NewConfigItemValueMap()
	oldCfg := NewConfigItemValueMap() // empty — no agent settings
	// Invalid loglevel for a known agent key, no old value → uses spec default
	val, err := specMap.ParseItem(newCfg, oldCfg, "agent.downloader.debug.loglevel", "badlevel")
	assert.Error(t, err)
	// default value should have been set
	spec := specMap.AgentSettings[LogLevel]
	assert.Equal(t, spec.StringDefault, val.StrValue)
}

// parseValue — TriState and Bool error branches
func TestParseValueTriStateBoolErrors(t *testing.T) {
	specMap := NewConfigItemSpecMap()

	// TriState: parse an invalid value → error path sets TriStateDefault
	newCfg := DefaultConfigItemValueMap()
	oldCfg := DefaultConfigItemValueMap()
	_, err := specMap.ParseItem(newCfg, oldCfg, string(NetworkFallbackAnyEth), "badtristate")
	assert.Error(t, err)

	// Bool: parse an invalid value → error path sets BoolDefault
	newCfg2 := DefaultConfigItemValueMap()
	oldCfg2 := DefaultConfigItemValueMap()
	_, err2 := specMap.ParseItem(newCfg2, oldCfg2, string(UsbAccess), "notabool")
	assert.Error(t, err2)
}

// makeURLValidator — empty addr branch returns nil immediately
func TestMakeURLValidatorEmptyAddr(t *testing.T) {
	specMap := NewConfigItemSpecMap()
	// Both HTTP and HTTPS URL validators accept empty string
	httpSpec := specMap.GlobalSettings[DiagProbeRemoteHTTPEndpoint]
	assert.NoError(t, httpSpec.StringValidator(""))
	httpsSpec := specMap.GlobalSettings[DiagProbeRemoteHTTPSEndpoint]
	assert.NoError(t, httpsSpec.StringValidator(""))
}
