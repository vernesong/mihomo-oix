package lightgbm

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/log"
)

// parseTransformsContent parses the [transforms] section: [order] maps index=feature_name,
// [definitions] holds scalers keyed "id_param" (std_type, std_features, std_mean, ...);
// the top level carries untransformed_features and transform. Indices and parameter
// arrays must match the feature order and count.

// defaultFeatureOrder is the slot order the shipped models are trained with; every caller
// only reads it, a new slot must be appended at the end.
var defaultFeatureOrder = map[int]string{
	0:  "success",
	1:  "failure",
	2:  "connect_time",
	3:  "latency",
	4:  "upload_mb",
	5:  "history_upload_mb",
	6:  "maxuploadrate_kb",
	7:  "history_maxuploadrate_kb",
	8:  "download_mb",
	9:  "history_download_mb",
	10: "maxdownloadrate_kb",
	11: "history_maxdownloadrate_kb",
	12: "duration_minutes",
	13: "history_duration_minutes",
	14: "last_used_seconds",
	15: "is_udp",
	16: "is_tcp",
	17: "loss_rate",
	18: "cumul_loss_rate",
	19: "asn_feature",
	20: "country_feature",
	21: "address_feature",
	22: "port_feature",
	23: "traffic_ratio",
	24: "traffic_density",
	25: "connection_type_feature",
	26: "asn_hash",
	27: "host_hash",
	28: "ip_hash",
	29: "geoip_hash",
	30: "exit_region",
	31: "exit_asn_hash",
}

type TransformType string

const (
	StandardScalerTransform TransformType = "StandardScaler"
	RobustScalerTransform   TransformType = "RobustScaler"

	// the training pipeline appends the [transforms] section to the end of the model file
	transformsTailSize = 16384
	transformsStart    = "[transforms]"
	transformsEnd      = "[/transforms]"
)

// scalerOffset names the parameter each supported scaler subtracts before dividing by "scale".
var scalerOffset = map[TransformType]string{
	StandardScalerTransform: "mean",
	RobustScalerTransform:   "center",
}

type TransformParams struct {
	Type           TransformType        `json:"type"`
	FeatureIndices []int                `json:"feature_indices"`
	Parameters     map[string][]float64 `json:"parameters"`
}

type FeatureTransforms struct {
	TransformsEnabled     bool              `json:"transforms_enabled"`
	FeatureOrder          map[int]string    `json:"order"`
	Transforms            []TransformParams `json:"transforms"`
	UntransformedFeatures []string          `json:"untransformed_features"`
}

// parseTransforms reads the [transforms] section of a model file. A section that enables
// transforms must be complete and valid, because the trees were trained on the scaled
// values; a disabled or absent section is never applied, so its content cannot matter.
func parseTransforms(data []byte) (*FeatureTransforms, error) {
	if len(data) > transformsTailSize {
		data = data[len(data)-transformsTailSize:]
	}
	content := string(data)

	startIdx := strings.Index(content, transformsStart)
	if startIdx == -1 {
		return &FeatureTransforms{
			FeatureOrder: defaultFeatureOrder,
			Transforms:   []TransformParams{},
		}, nil
	}
	content = content[startIdx+len(transformsStart):]

	endIdx := strings.Index(content, transformsEnd)
	if endIdx == -1 {
		return nil, errors.New("found transforms start marker but no end marker")
	}

	featureTransforms, err := parseTransformsContent(content[:endIdx])
	if !featureTransforms.TransformsEnabled {
		if err != nil {
			log.Warnln("[Smart] Ignored errors in disabled transforms: %v", err)
		}
		return featureTransforms, nil
	}
	if err != nil {
		return nil, err
	}
	if err := featureTransforms.validate(); err != nil {
		return nil, err
	}
	return featureTransforms, nil
}

// parseTransformsContent returns everything it could parse together with the problems
// it found; the caller decides whether they matter.
func parseTransformsContent(content string) (*FeatureTransforms, error) {
	featureTransforms := &FeatureTransforms{
		FeatureOrder: make(map[int]string),
		Transforms:   []TransformParams{},
	}

	lines := strings.Split(content, "\n")
	currentSection := ""

	transformDefs := make(map[string]map[string]string)
	problems := []string{}

	for lineNum, line := range lines {
		line = strings.TrimSpace(line)

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sectionName := strings.Trim(line, "[]")

			if strings.HasPrefix(sectionName, "/") {
				currentSection = ""
				continue
			} else {
				currentSection = sectionName
				continue
			}
		}

		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		switch currentSection {
		case "order":
			idx, err := strconv.Atoi(key)
			if err != nil {
				problems = append(problems, fmt.Sprintf("invalid feature index '%s' at line %d", key, lineNum+1))
				continue
			}
			if idx < 0 || idx >= MaxFeatureSize {
				problems = append(problems, fmt.Sprintf("feature index %d out of range [0, %d) at line %d", idx, MaxFeatureSize, lineNum+1))
				continue
			}
			featureTransforms.FeatureOrder[idx] = value

		case "definitions":
			if transformID, paramName, found := strings.Cut(key, "_"); found {
				if transformDefs[transformID] == nil {
					transformDefs[transformID] = make(map[string]string)
				}
				transformDefs[transformID][paramName] = value
			}

		default:
			switch key {
			case "transform":
				featureTransforms.TransformsEnabled = value == "true"
			case "untransformed_features":
				featureTransforms.UntransformedFeatures = parseStringArray(value)
			}
		}
	}

	for transformID, params := range transformDefs {
		transform, err := buildTransformParams(params)
		if err != nil {
			problems = append(problems, fmt.Sprintf("failed to build transform %s: %v", transformID, err))
			continue
		}

		if len(transform.FeatureIndices) == 0 {
			problems = append(problems, fmt.Sprintf("transform %s has no feature indices", transformID))
			continue
		}

		validIndices := true
		for _, idx := range transform.FeatureIndices {
			if idx < 0 || idx >= MaxFeatureSize {
				problems = append(problems, fmt.Sprintf("transform %s contains invalid feature index %d", transformID, idx))
				validIndices = false
				break
			}
		}

		if !validIndices {
			continue
		}

		featureTransforms.Transforms = append(featureTransforms.Transforms, *transform)
	}

	if len(featureTransforms.FeatureOrder) == 0 {
		featureTransforms.FeatureOrder = defaultFeatureOrder
	} else {
		for idx, name := range defaultFeatureOrder {
			if _, exists := featureTransforms.FeatureOrder[idx]; !exists {
				featureTransforms.FeatureOrder[idx] = name
			}
		}
	}

	if len(problems) > 0 {
		return featureTransforms, errors.New(strings.Join(problems, "; "))
	}
	return featureTransforms, nil
}

func buildTransformParams(params map[string]string) (*TransformParams, error) {
	transform := &TransformParams{
		Parameters: make(map[string][]float64),
	}

	if typeStr, exists := params["type"]; exists {
		transform.Type = TransformType(typeStr)
	} else {
		return nil, fmt.Errorf("missing transform type")
	}

	if featuresStr, exists := params["features"]; exists {
		indices, err := parseIntArray(featuresStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse feature indices: %v", err)
		}
		transform.FeatureIndices = indices
	} else {
		return nil, fmt.Errorf("missing feature indices")
	}

	for paramName, paramValue := range params {
		if paramName != "type" && paramName != "features" {
			values, err := parseFloatArray(paramValue)
			if err != nil {
				return nil, fmt.Errorf("failed to parse parameter %s: %v", paramName, err)
			}
			transform.Parameters[paramName] = values
		}
	}

	return transform, nil
}

func parseFloatArray(value string) ([]float64, error) {
	if value == "" {
		return []float64{}, nil
	}

	parts := strings.Split(value, ",")
	result := make([]float64, len(parts))

	for i, part := range parts {
		val, err := strconv.ParseFloat(strings.TrimSpace(part), 64)
		if err != nil {
			return nil, fmt.Errorf("failed to parse float '%s': %v", part, err)
		}
		result[i] = val
	}

	return result, nil
}

func parseIntArray(value string) ([]int, error) {
	if value == "" {
		return []int{}, nil
	}

	parts := strings.Split(value, ",")
	result := make([]int, len(parts))

	for i, part := range parts {
		val, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("failed to parse integer '%s': %v", part, err)
		}
		result[i] = val
	}

	return result, nil
}

func parseStringArray(value string) []string {
	if value == "" {
		return []string{}
	}

	parts := strings.Split(value, ",")
	result := make([]string, len(parts))

	for i, part := range parts {
		result[i] = strings.TrimSpace(part)
	}

	return result
}

// ApplyTransforms returns a scaled copy of features. The transforms were validated when
// the model was loaded: indices inside the computed slots, one offset and one non-zero
// scale per index.
func (ft *FeatureTransforms) ApplyTransforms(features []float64) []float64 {
	if ft == nil || !ft.TransformsEnabled || len(ft.Transforms) == 0 {
		return features
	}

	result := make([]float64, len(features))
	copy(result, features)

	for _, transform := range ft.Transforms {
		offset := transform.Parameters[scalerOffset[transform.Type]]
		scale := transform.Parameters["scale"]
		for i, idx := range transform.FeatureIndices {
			if idx < len(result) {
				result[idx] = (result[idx] - offset[i]) / scale[i]
			}
		}
	}

	return result
}

// IsCompatible reports whether a parsed transform file still matches the feature slots
// of the model; a mismatch means the model was trained with another slot order.
func (ft *FeatureTransforms) IsCompatible() bool {
	if ft == nil || !ft.TransformsEnabled {
		return true
	}
	if len(ft.FeatureOrder) != len(defaultFeatureOrder) {
		return false
	}
	for idx, name := range defaultFeatureOrder {
		if ft.FeatureOrder[idx] != name {
			return false
		}
	}
	return true
}

// validate rejects transforms this build cannot apply exactly as trained. The feature
// order and the index ranges are settled by parseTransformsContent.
func (ft *FeatureTransforms) validate() error {
	for i, transform := range ft.Transforms {
		offsetName, supported := scalerOffset[transform.Type]
		if !supported {
			return fmt.Errorf("transform %d: unsupported transform type %s", i, transform.Type)
		}

		for _, name := range []string{offsetName, "scale"} {
			values := transform.Parameters[name]
			if len(values) != len(transform.FeatureIndices) {
				return fmt.Errorf("transform %d: %s %s parameter count mismatch", i, transform.Type, name)
			}
			for j, v := range values {
				if math.IsNaN(v) || math.IsInf(v, 0) || (name == "scale" && v == 0) {
					return fmt.Errorf("transform %d: %s %s[%d] is %v", i, transform.Type, name, j, v)
				}
			}
		}
	}

	return nil
}

func (ft *FeatureTransforms) DebugTransforms() {
	if ft == nil {
		log.Debugln("[Smart] FeatureTransforms is nil")
		return
	}

	transformSummary := make([]string, len(ft.Transforms))
	for i, transform := range ft.Transforms {
		transformSummary[i] = fmt.Sprintf("%s[%d features]", transform.Type, len(transform.FeatureIndices))
	}

	log.Debugln("[Smart] FeatureTransforms: enabled=%v, features=%d, transforms=%d [%s], untransformed=%v",
		ft.TransformsEnabled, len(ft.FeatureOrder), len(ft.Transforms),
		strings.Join(transformSummary, ", "), ft.UntransformedFeatures)
}
