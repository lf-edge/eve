// Copyright (c) 2020-2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	containertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/google/go-cmp/cmp"
	metrics "github.com/lf-edge/eve-api/go/metrics"
	nestedapp "github.com/lf-edge/eve-api/go/nestedappinstancemetrics"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// dockerAPIPort - unencrypted docker socket for remote password-less access
const dockerAPIPort int = 2375

// dockerAPIVersion - docker API version used
const dockerAPIVersion string = "1.40"

const (
	// See detail in https://github.com/lf-edge/eve-tools/blob/master/runtimemetrics/README.md

	// nestedAppDomainAppPort - TCP port for nested domain app stats for runtime to provide app list and metrics
	// this is used in the http://<runtime-ip>:57475, where the <runtime-ip> is the 'GetStatsIPAddr' of the AppNetworkStatus
	// and the deployment type is 'Docker'
	nestedAppDomainAppPort int = 57475
	// nestedAppDomainAppListURL - URL to get nested domain app list
	nestedAppDomainAppListURL = "/api/v1/inventory/nested-app-id"
	// nestedAppDomainAppMetricsURL - URL to get nested domain app metrics with nested-app uuid
	nestedAppDomainAppMetricsURL = "/api/v1/metrics/nested-app-id/"
	// nestedAppRuntimeDiskMetricURL - URL to get the runtime level storage metrics
	nestedAppRuntimeDiskMetricURL = "/api/v1/storagemetrics/runtime"
	// nestedAppRuntimeStatusURL - URL to get the runtime's status, e.g. errors
	// applying cloud-init config
	nestedAppRuntimeStatusURL = "/api/v1/runtime/status"
	// maxDockerResponseSize bounds a single response body from the app Docker API.
	maxDockerResponseSize = 10 << 20 // 10 MiB
	// dockerAPITimeout bounds each Docker API call.
	dockerAPITimeout = 30 * time.Second
	// maxNestedAppResponseSize bounds a nested-app runtime metrics HTTP response.
	maxNestedAppResponseSize = 10 << 20 // 10 MiB
	// nestedAppHTTPTimeout bounds each nested-app runtime metrics HTTP request.
	nestedAppHTTPTimeout = 30 * time.Second
)

// limitedResponseTransport caps the size of response bodies returned by the
// app-provided Docker endpoint.
type limitedResponseTransport struct {
	base  http.RoundTripper
	limit int64
}

// limitedReadCloser returns an error once more than the configured number of
// bytes has been read.
type limitedReadCloser struct {
	inner     io.ReadCloser
	remaining int64
}

func (t *limitedResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	// Bound the body the Docker client will read. remaining is limit+1 so a body
	// of exactly limit bytes is still delivered in full, while a larger one trips
	// the error in limitedReadCloser.Read instead of being silently truncated.
	// The cutoff is approximate to within a byte, which is immaterial at this cap.
	resp.Body = &limitedReadCloser{inner: resp.Body, remaining: t.limit + 1}
	return resp, nil
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, fmt.Errorf("response body exceeds maximum allowed size")
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.inner.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func (l *limitedReadCloser) Close() error { return l.inner.Close() }

// appContainerKey identifies a container on the device: container names are
// unique only within one app (e.g. every IoT Edge app has an edgeAgent).
type appContainerKey struct {
	appUUID       uuid.UUID
	containerName string
}

// check if we need to launch the goroutine to collect App container stats
func (z *zedrouter) checkAppContainerStatsCollecting(config *types.AppNetworkConfig,
	status *types.AppNetworkStatus) {

	var changed bool
	if config != nil {
		if !status.GetStatsIPAddr.Equal(config.GetStatsIPAddr) {
			status.GetStatsIPAddr = config.GetStatsIPAddr
			status.DeploymentType = config.DeploymentType
			changed = true
		}
	} else {
		if status.GetStatsIPAddr != nil {
			status.GetStatsIPAddr = nil
			status.DeploymentType = types.AppRuntimeTypeUnSpecified
			changed = true
		}
	}
	if !changed {
		return
	}
	// The last status of a stopped or re-addressed runtime is stale.
	z.unpublishAppRuntimeStatus(status.Key())
	z.publishAppNetworkStatus(status)
	if status.GetStatsIPAddr != nil {
		z.ensureAppContainerStatsAreCollected()
	}
}

func (z *zedrouter) unpublishAppRuntimeStatus(key string) {
	if _, err := z.pubAppRuntimeStatus.Get(key); err != nil {
		return
	}
	if err := z.pubAppRuntimeStatus.Unpublish(key); err != nil {
		z.log.Errorf("unpublishAppRuntimeStatus(%s) failed: %v", key, err)
	}
}

// goroutine for App container stats collection
func (z *zedrouter) collectAppContainerStats() {
	z.log.Functionf("collectAppContainerStats: containerStats, started")
	// cache the container last timestamp of log entries of the batch
	lastLogTime := make(map[appContainerKey]time.Time)
	appStatsCollectTimer := time.NewTimer(
		time.Duration(z.appContainerStatsInterval) * time.Second)
	for {
		select {
		case <-appStatsCollectTimer.C:
			items, stopped := z.maybeStopAppContainerStatsCollecting()
			if stopped {
				return
			}
			// forget the containers of deleted apps
			for key := range lastLogTime {
				if _, exists := items[key.appUUID.String()]; !exists {
					delete(lastLogTime, key)
				}
			}

			var acNum, numlogs int
			collectTime := time.Now() // all apps collection assign the same timestamp
			for _, st := range items {
				status := st.(types.AppNetworkStatus)
				// When the GetStatsIPAddr is configured, we need to handle collecting stats
				// for various deployment types, defined by the DeploymentType. At this moment,
				// we have two types of deployment for stats collection: Docker-Compose and IoT-Edge.
				if status.GetStatsIPAddr != nil {
					switch status.DeploymentType {
					case types.AppRuntimeTypeDocker:
						z.getNestedDomainAppMetrics(status, &acNum)
						z.getNestedAppRuntimeDiskMetric(status)
						z.getNestedAppRuntimeStatus(status)
					default:
						z.getIotEdgeMetricsAndLogs(status, collectTime, lastLogTime, &acNum, &numlogs)
					}
				}
			}
			// log output every 5 min, see this goroutine running status and number
			// of containers from App
			z.log.Functionf("collectAppContainerStats: containerStats, %d processed. "+
				"total log entries %d, reset timer", acNum, numlogs)

			appStatsCollectTimer = time.NewTimer(
				time.Duration(z.appContainerStatsInterval) * time.Second)
		}
	}
}

func (z *zedrouter) ensureAppContainerStatsAreCollected() {
	z.appContainerStatsMutex.Lock()
	if !z.appContainerStatsCollecting {
		z.appContainerStatsCollecting = true
		z.appContainerStatsMutex.Unlock()
		z.log.Functionf("Creating %s at %s", "appStatusAndLogCollect",
			agentlog.GetMyStack())
		go z.collectAppContainerStats()
	} else {
		z.appContainerStatsMutex.Unlock()
	}
}

func (z *zedrouter) maybeStopAppContainerStatsCollecting() (map[string]interface{}, bool) {
	var numStatsIP int
	z.appContainerStatsMutex.Lock()
	pub := z.pubAppNetworkStatus
	items := pub.GetAll()
	for _, st := range items {
		status := st.(types.AppNetworkStatus)
		if status.GetStatsIPAddr != nil {
			numStatsIP++
		}
	}
	if numStatsIP == 0 {
		z.log.Functionf("maybeStopAppContainerStatsCollecting: no stats IP anymore. " +
			"stop and exit out")
		z.appContainerStatsCollecting = false
		z.appContainerStatsMutex.Unlock()
		return items, true
	}
	z.appContainerStatsMutex.Unlock()
	return items, false
}

func (z *zedrouter) getAppContainerStats(cli *client.Client,
	containers []containertypes.Summary) types.AppContainerMetrics {
	var acMetrics types.AppContainerMetrics

	for _, container := range containers {
		// the main purpose of Inspect is to obtain the container start time for CPU stats
		cjson, err := cli.ContainerInspect(context.Background(), container.ID)
		if err != nil {
			z.log.Errorf("getAppContainerStats: container inspect for %s, error %v",
				container.ID, err)
			continue
		}
		startTime, _ := time.Parse(time.RFC3339Nano, cjson.State.StartedAt)

		stats, err := cli.ContainerStats(context.Background(), container.ID, false)
		if err != nil {
			z.log.Errorf("getAppContainerStats: container stats for %s, error %v\n",
				container.Names[0], err)
			continue
		}

		acStats, err := z.processAppContainerStats(stats, container, startTime)
		// Close the stats body to release its connection and read goroutine.
		stats.Body.Close()
		if err != nil {
			z.log.Errorf("getAppContainerStats: process stats for %s, error %v\n",
				container.Names[0], err)
			continue
		}
		z.log.Tracef("getAppContainerStats: container stats %v", acStats)
		acMetrics.StatsList = append(acMetrics.StatsList, acStats)
	}

	return acMetrics
}

func (z *zedrouter) processAppContainerStats(stats containertypes.StatsResponseReader,
	container containertypes.Summary, startTime time.Time) (types.AppContainerStats, error) {
	var acStats types.AppContainerStats
	var v *containertypes.StatsResponse

	dec := json.NewDecoder(stats.Body)
	err := dec.Decode(&v)
	if err != nil {
		return acStats, err
	}

	acStats.ContainerName = strings.Trim(container.Names[0], "/")
	acStats.Status = container.Status

	acStats.Pids = uint32(v.PidsStats.Current)

	// Container CPU stats
	acStats.CPUTotal = v.CPUStats.CPUUsage.TotalUsage
	acStats.SystemCPUTotal = v.CPUStats.SystemUsage
	acStats.Uptime = startTime.UnixNano()

	// Container memory stats, convert bytes to Mbytes
	acStats.UsedMem = uint32(base.RoundToMbytes(v.MemoryStats.Usage))
	acStats.AllocatedMem = uint32(base.RoundToMbytes(v.MemoryStats.Limit))

	// Container network stats, in bytes
	networks := v.Networks
	for _, n := range networks {
		acStats.RxBytes += n.RxBytes
		acStats.TxBytes += n.TxBytes
	}

	// Container Block IO stats, convert bytes to Mbytes
	blkioStats := v.BlkioStats
	for _, bioEntry := range blkioStats.IoServiceBytesRecursive {
		switch strings.ToLower(bioEntry.Op) {
		case "read":
			acStats.ReadBytes += bioEntry.Value
		case "write":
			acStats.WriteBytes += bioEntry.Value
		}
	}
	acStats.ReadBytes = base.RoundToMbytes(acStats.ReadBytes)
	acStats.WriteBytes = base.RoundToMbytes(acStats.WriteBytes)

	return acStats, nil
}

func (z *zedrouter) getAppContainerLogs(status types.AppNetworkStatus,
	last map[appContainerKey]time.Time, cli *client.Client,
	containers []containertypes.Summary) int {
	var numlogs int
	appUUID := status.UUIDandVersion.UUID

	for _, container := range containers {
		var buf bytes.Buffer
		var lasttime, newtime, message string
		containerName := strings.Trim(container.Names[0], "/")
		key := appContainerKey{appUUID: appUUID, containerName: containerName}
		if lt, ok := last[key]; ok {
			lasttime = lt.Format(time.RFC3339Nano)
		}
		out, err := cli.ContainerLogs(context.Background(), container.ID,
			containertypes.LogsOptions{
				ShowStdout: true,
				ShowStderr: true,
				Timestamps: true,
				Since:      lasttime,
			})
		if err != nil {
			z.log.Errorf("getAppContainerLogs: log output error %v", err)
			continue
		}

		stdcopy.StdCopy(&buf, &buf, io.LimitReader(out, 100000))
		// Close the log stream so its connection and read goroutine are freed.
		out.Close()
		logLines := strings.Split(buf.String(), "\n")
		numlogs += len(logLines)
		z.log.Tracef("getAppContainerLogs: container %s, lasttime %s, lines %d",
			containerName, lasttime, len(logLines))
		for _, line := range logLines {
			sline := strings.SplitN(line, " ", 2)
			time := sline[0]
			if len(time) > 0 && len(sline) == 2 {
				newtime = time
				// Some message has timestamp like:
				//	[\u003c6\u003e 2020-06-23 22:29:01.871 +00:00 [INF] - ]
				// Remove the timestamp in message if any since we always have timestamp
				msg := strings.SplitN(sline[1], " +00:00 [", 2)
				if len(msg) > 1 {
					message = " [" + msg[1]
				} else {
					message = msg[0]
				}
				// Insert container-name, app-UUID and module timestamp in log
				// to be processed by newlogd.
				// Use customized appContainerLogger independent of pillar logger
				aclogger := z.appContainerLogger.WithFields(logrus.Fields{
					"appuuid":       status.UUIDandVersion.UUID.String(),
					"containername": containerName,
					"eventtime":     time,
				})
				aclogger.Infof("%s", message)
			}
		}
		// remember the last entry time by a container
		if newtime != "" {
			t, err := time.Parse(time.RFC3339Nano, newtime)
			if err != nil {
				z.log.Errorf("getAppContainerLogs: time parse error %v", err)
				t = time.Now()
			}
			// skip the last timestamp next round
			last[key] = t.Add(2 * time.Nanosecond)
		}
	}

	// cleanup saved timestamp if container is removed
	for key := range last {
		if key.appUUID != appUUID {
			continue
		}
		var found bool
		for _, container := range containers {
			containerName := strings.Trim(container.Names[0], "/")
			if key.containerName == containerName {
				found = true
				break
			}
		}
		if !found {
			delete(last, key)
		}
	}
	return numlogs
}

func (z *zedrouter) getAppContainers(status types.AppNetworkStatus) (
	*client.Client, []containertypes.Summary, error) {
	containerEndpoint := "tcp://" + status.GetStatsIPAddr.String() +
		":" + strconv.Itoa(dockerAPIPort)
	cli, err := client.NewClientWithOpts(
		client.WithHost(containerEndpoint),
		client.WithVersion(dockerAPIVersion),
		client.WithHTTPClient(&http.Client{
			Timeout: dockerAPITimeout,
			Transport: &limitedResponseTransport{
				base:  http.DefaultTransport,
				limit: maxDockerResponseSize,
			},
		}))
	if err != nil {
		z.log.Errorf("getAppContainers: client create failed, error %v", err)
		return nil, nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), dockerAPITimeout)
	defer cancel()
	containers, err := cli.ContainerList(ctx, containertypes.ListOptions{})
	if err != nil {
		z.log.Errorf("getAppContainers: Container list error %v", err)
		return nil, nil, err
	}

	return cli, containers, nil
}

// getIotEdgeMetricsAndLogs collects the metrics and logs for IoT-Edge
func (z *zedrouter) getIotEdgeMetricsAndLogs(status types.AppNetworkStatus,
	collectTime time.Time, lastLogTime map[appContainerKey]time.Time, acNum, numlogs *int) {
	// get a list of containers and client handle
	cli, containers, err := z.getAppContainers(status)
	if err != nil {
		z.log.Errorf(
			"getIotEdgeMetricsAndLogs: can't get App Containers %s on %s, %v",
			status.UUIDandVersion.UUID.String(), status.GetStatsIPAddr.String(),
			err)
		return
	}
	defer cli.Close()
	*acNum += len(containers)

	// collect container stats, and publish to zedclient
	acMetrics := z.getAppContainerStats(cli, containers)
	if len(acMetrics.StatsList) > 0 {
		acMetrics.UUIDandVersion = status.UUIDandVersion
		acMetrics.CollectTime = collectTime
		z.pubAppContainerStats.Publish(acMetrics.Key(), acMetrics)
	}

	// collect container logs and send through the logging system
	*numlogs += z.getAppContainerLogs(status, lastLogTime, cli, containers)
}

// Helper function to construct the URL for nested app operations
func buildNestedAppURL(status types.AppNetworkStatus, endpoint string, appID string) string {
	baseURL := fmt.Sprintf("http://%s:%d%s", status.GetStatsIPAddr.String(), nestedAppDomainAppPort, endpoint)
	if appID != "" {
		return baseURL + appID
	}
	return baseURL
}

// getNestedDomainAppMetrics collects the metrics for nested domain apps
// this does several tasks:
// - http request to runtime agent to get the list of nested domain apps
// - publish the nested domain apps, currently it can be used by 'newlogd'
// - http request to runtime agent to get the metrics for each nested domain app
// - publish the metrics to zedagent w/ types.AppContainerStats
func (z *zedrouter) getNestedDomainAppMetrics(status types.AppNetworkStatus, acNum *int) {
	// first get the list of nested domain apps
	nestedApps, err := z.getNestedDomainAppList(status)
	if err != nil {
		z.log.Errorf("getNestedDomainAppMetrics: failed to get nested app list, error: %v", err)
		return
	}

	*acNum += len(nestedApps)
	var acMetrics types.AppContainerMetrics
	acMetrics.UUIDandVersion = status.UUIDandVersion
	acMetrics.CollectTime = time.Now()

	// for each nested domain app, get the metrics
	// this list of nested app metrics is published to zedclient
	// and to be uploaded to the controller along with the runtime or parent app metrics
	for _, nestedApp := range nestedApps {
		url := buildNestedAppURL(status, nestedAppDomainAppMetricsURL, nestedApp.UUIDandVersion.UUID.String())

		data, err := fetchHTTPData(url)
		if err != nil {
			z.log.Errorf("getNestedDomainAppMetrics: %v", err)
			continue
		}

		var nastat nestedapp.NestedAppMetrics
		if err := protojson.Unmarshal(data, &nastat); err != nil {
			z.log.Errorf("getNestedDomainAppMetrics: failed to decode JSON data, error: %v", err)
			continue
		}

		acStats := types.AppContainerStats{
			ContainerName:  nastat.Id,
			Status:         nastat.Status,
			Pids:           nastat.Pids,
			Uptime:         nastat.Uptime,
			CPUTotal:       nastat.CPUTotal,
			SystemCPUTotal: nastat.SystemCPUTotal,
			UsedMem:        nastat.UsedMem,
			AllocatedMem:   nastat.AllocatedMem,
			TxBytes:        nastat.TxBytes,
			RxBytes:        nastat.RxBytes,
			ReadBytes:      nastat.ReadBytes,
			WriteBytes:     nastat.WriteBytes,
		}
		acMetrics.StatsList = append(acMetrics.StatsList, acStats)
	}
	// send for zedagent to pack w/ parent app metrics
	z.pubAppContainerStats.Publish(acMetrics.Key(), acMetrics)

	z.log.Functionf("getNestedDomainAppMetrics: collected metrics %+v", acMetrics)
}

// getNestedDomainAppList gets the list of nested domain apps
func (z *zedrouter) getNestedDomainAppList(status types.AppNetworkStatus) ([]types.NestedAppDomainStatus, error) {
	pub := z.pubNestedAppDomainStatus
	existingItems := pub.GetAll()
	existingNestedApps := make(map[string]types.NestedAppDomainStatus)

	// Save existing items for later comparison
	for _, st := range existingItems {
		nestedApp := st.(types.NestedAppDomainStatus)
		existingNestedApps[nestedApp.UUIDandVersion.UUID.String()] = nestedApp
	}

	// Get the JSON data from the Runtime endpoint
	url := buildNestedAppURL(status, nestedAppDomainAppListURL, "")

	data, err := fetchHTTPData(url)
	if err != nil {
		z.log.Errorf("getNestedDomainAppMetrics: %v", err)
		return nil, err
	}

	var nestedAppInventory nestedapp.NestedAppInventory
	// Decode the JSON data into the protobuf struct
	if err := protojson.Unmarshal(data, &nestedAppInventory); err != nil {
		z.log.Errorf("getNestedAppListAndMetrics: failed to decode JSON data using protojson, error: %v", err)
		return nil, err
	}

	// Process the nested app IDs
	var nestedapps []types.NestedAppDomainStatus
	newNestedApps := make(map[string]types.NestedAppDomainStatus)
	for _, nestedAppID := range nestedAppInventory.Apps {
		nestedAppUUID, err := uuid.FromString(nestedAppID.AppId)
		if err != nil {
			z.log.Errorf("getNestedAppListAndMetrics: invalid UUID %s, error: %v", nestedAppID.AppId, err)
			continue
		}

		nestedApp := types.NestedAppDomainStatus{
			UUIDandVersion: types.UUIDandVersion{UUID: nestedAppUUID},
			DisplayName:    nestedAppID.AppName,
			DisableLogs:    nestedAppID.DisableLogs,
			ParentAppUUID:  status.UUIDandVersion.UUID,
		}

		newNestedApps[nestedAppID.AppId] = nestedApp
		nestedapps = append(nestedapps, nestedApp)
	}

	// Compare old and new sets of nested apps and publish if different
	for uuidStr, newNestedApp := range newNestedApps {
		if existingNestedApp, exists := existingNestedApps[uuidStr]; !exists || !cmp.Equal(existingNestedApp, newNestedApp) {
			z.log.Functionf("getNestedAppListAndMetrics: publish nestedApp %+v", newNestedApp)
			z.pubNestedAppDomainStatus.Publish(newNestedApp.Key(), newNestedApp)
		}
	}

	// handle removed nested apps
	for uuidStr := range existingNestedApps {
		if _, exists := newNestedApps[uuidStr]; !exists {
			z.log.Functionf("getNestedAppListAndMetrics: remove nestedApp with UUID %s", uuidStr)
			z.pubNestedAppDomainStatus.Unpublish(uuidStr)
		}
	}

	return nestedapps, nil
}

// httpStatusError reports a non-200 response from a nested-app runtime endpoint.
type httpStatusError struct {
	url        string
	statusCode int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("unexpected status code %d from %s", e.statusCode, e.url)
}

// fetchHTTPData fetches data from the given URL
func fetchHTTPData(url string) ([]byte, error) {
	httpClient := &http.Client{Timeout: nestedAppHTTPTimeout}
	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch data from %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{url: url, statusCode: resp.StatusCode}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxNestedAppResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body from %s: %w", url, err)
	}
	if int64(len(data)) > maxNestedAppResponseSize {
		return nil, fmt.Errorf("response from %s exceeds max size %d bytes", url, maxNestedAppResponseSize)
	}

	return data, nil
}

func (z *zedrouter) getNestedAppRuntimeDiskMetric(status types.AppNetworkStatus) {
	url := buildNestedAppURL(status, nestedAppRuntimeDiskMetricURL, "")
	data, err := fetchHTTPData(url)
	if err != nil {
		z.log.Errorf("getNestedAppRuntimeDiskMetric: %v", err)
		return
	}

	var naStorageMetric metrics.NestedAppRuntimeDiskMetric
	if err := proto.Unmarshal(data, &naStorageMetric); err != nil {
		z.log.Errorf("getNestedAppRuntimeDiskMetric: failed to decode proto data, error: %v", err)
		return
	}

	psMetric := types.NestedAppRuntimeDiskMetric{
		UUID:             naStorageMetric.Uuid,
		TotalMb:          naStorageMetric.TotalMb,
		UsedMb:           naStorageMetric.UsedMb,
		AllocatedMb:      naStorageMetric.AllocatedMb,
		DependentSpaceMb: make(map[string]types.FsUsedMetric),
	}
	for naAppID, naAppFsUsed := range naStorageMetric.GetDependentSpaceMb() {
		psMetric.DependentSpaceMb[naAppID] = types.FsUsedMetric{
			UsedMb:      naAppFsUsed.UsedMb,
			AllocatedMb: naAppFsUsed.AllocatedMb,
		}
	}
	z.pubNestedAppRuntimeStorageMetric.Publish(psMetric.Key(), psMetric)
}

// getNestedAppRuntimeStatus fetches the runtime's RuntimeStatus (e.g. errors applying
// cloud-init config) and publishes it as AppRuntimeStatus for zedmanager.
func (z *zedrouter) getNestedAppRuntimeStatus(status types.AppNetworkStatus) {
	url := buildNestedAppURL(status, nestedAppRuntimeStatusURL, "")
	data, err := fetchHTTPData(url)
	if err != nil {
		// A runtime predating this endpoint has no route for it and answers 404;
		// that is expected, so do not log it on every collection cycle.
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && statusErr.statusCode == http.StatusNotFound {
			z.log.Tracef("getNestedAppRuntimeStatus: %v", err)
			return
		}
		z.log.Errorf("getNestedAppRuntimeStatus: %v", err)
		return
	}

	var runtimeStatus nestedapp.RuntimeStatus
	if err := proto.Unmarshal(data, &runtimeStatus); err != nil {
		z.log.Errorf("getNestedAppRuntimeStatus: failed to decode proto data, error: %v", err)
		return
	}

	key := status.Key()
	if id := runtimeStatus.GetId(); id != "" && !strings.EqualFold(id, key) {
		z.log.Warnf("getNestedAppRuntimeStatus: ignoring status for id %.64q, expected %s",
			id, key)
		return
	}
	desc := runtimeStatusToErrorDescription(&runtimeStatus)
	item, _ := z.pubAppRuntimeStatus.Get(key)
	old, exists := item.(types.AppRuntimeStatus)
	if desc.Error == "" {
		z.unpublishAppRuntimeStatus(key)
		return
	}
	// Without a runtime timestamp, keep the earlier time for an unchanged error
	// so that each poll does not republish it.
	if desc.ErrorTime.IsZero() && exists &&
		old.Error == desc.Error && old.ErrorSeverity == desc.ErrorSeverity {
		desc.ErrorTime = old.ErrorTime
	}
	// This poll's snapshot can predate a halt or re-address of the app, after
	// which the main loop has already unpublished its runtime status.
	if cur, _ := z.pubAppNetworkStatus.Get(key); cur == nil ||
		!cur.(types.AppNetworkStatus).GetStatsIPAddr.Equal(status.GetStatsIPAddr) {
		return
	}
	rtStatus := types.AppRuntimeStatus{UUID: key}
	rtStatus.SetErrorDescription(desc)
	if err := z.pubAppRuntimeStatus.Publish(key, rtStatus); err != nil {
		z.log.Errorf("getNestedAppRuntimeStatus: publish failed: %v", err)
	}
}

const (
	// Bound what a runtime's RuntimeStatus adds to a pubsub message, since
	// publishing an oversized message is fatal.
	maxRuntimeStatusEntries  = 4
	maxRuntimeStatusEntryLen = 160
)

// runtimeStatusToErrorDescription converts a runtime-reported RuntimeStatus into a
// size-bounded ErrorDescription that keeps the most severe entries. ErrorTime is
// the latest reported timestamp, or zero if none was reported.
func runtimeStatusToErrorDescription(rs *nestedapp.RuntimeStatus) types.ErrorDescription {
	type entry struct {
		desc string
		sev  types.ErrorSeverity
	}
	var entries []entry
	var ed types.ErrorDescription
	for _, e := range rs.GetErr() {
		if e.GetDescription() == "" {
			continue
		}
		// Unspecified and unknown values are reported as errors, matching
		// SetErrorDescription's handling of an unspecified severity.
		sev := types.ErrorSeverity(e.GetSeverity())
		if sev != types.ErrorSeverityNotice && sev != types.ErrorSeverityWarning {
			sev = types.ErrorSeverityError
		}
		entries = append(entries, entry{desc: e.GetDescription(), sev: sev})
		if t := e.GetTimestamp().AsTime(); t.Unix() > 0 && t.After(ed.ErrorTime) {
			ed.ErrorTime = t
		}
	}
	if len(entries) == 0 {
		return ed
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].sev != entries[j].sev {
			return entries[i].sev > entries[j].sev
		}
		return entries[i].desc < entries[j].desc
	})
	shown := min(len(entries), maxRuntimeStatusEntries)
	parts := make([]string, 0, shown+1)
	for _, e := range entries[:shown] {
		parts = append(parts, types.TruncateError(e.desc, maxRuntimeStatusEntryLen))
	}
	if dropped := len(entries) - shown; dropped > 0 {
		parts = append(parts, fmt.Sprintf(
			"[%d additional runtime messages omitted due to size limits]", dropped))
	}
	ed.Error = strings.Join(parts, "; ")
	ed.ErrorSeverity = entries[0].sev
	return ed
}
