package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/spec/protocol"
)

func (e *Engine) hostStore(vault, plugin string, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeStore()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	path := filepath.Join(e.root, "store", vault, plugin+".json")
	data, err := readStore(path)
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	switch params.Op {
	case protocol.StoreGet:
		val, ok := data[params.Key]
		if !ok {
			return marshalResp(req.ID, map[string]any{}, 0, "")
		}
		return marshalResp(req.ID, map[string]string{"value": val}, 0, "")
	case protocol.StoreSet:
		if params.Value == nil {
			return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "missing value")
		}
		data[params.Key] = *params.Value
		if err := writeStore(path, data); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		return marshalResp(req.ID, map[string]any{}, 0, "")
	case protocol.StoreDelete:
		delete(data, params.Key)
		if err := writeStore(path, data); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		return marshalResp(req.ID, map[string]any{}, 0, "")
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "unknown store op")
	}
}

func readStore(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	if len(raw) > storeFileCap {
		return nil, errors.New("store file is too large")
	}
	var data map[string]string
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	if data == nil {
		data = map[string]string{}
	}
	return data, nil
}

func writeStore(path string, data map[string]string) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(raw) > storeFileCap {
		return fmt.Errorf("store file would be %d bytes, over the %d limit", len(raw), storeFileCap)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
