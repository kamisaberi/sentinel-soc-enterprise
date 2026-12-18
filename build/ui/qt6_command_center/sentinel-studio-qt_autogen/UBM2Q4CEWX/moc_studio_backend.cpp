/****************************************************************************
** Meta object code from reading C++ file 'studio_backend.hpp'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.2)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../../../ui/qt6_command_center/include/studio/studio_backend.hpp"
#include <QtNetwork/QSslError>
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'studio_backend.hpp' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.10.2. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t {};
} // unnamed namespace

template <> constexpr inline auto sentinel_studio::StudioBackend::qt_create_metaobjectdata<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "sentinel_studio::StudioBackend",
        "managerAddrChanged",
        "",
        "snapshotUpdated",
        "telemetrySampled",
        "tick",
        "latencyUs",
        "cbfMarginScaled",
        "replayStateChanged",
        "onTelemetryTick",
        "onSlowPollTick",
        "onReplayTick",
        "pollManagerNow",
        "sendCopilotPrompt",
        "prompt",
        "launchForgeFinetune",
        "profile",
        "epochs",
        "exportForensicDossier",
        "fileUrl",
        "exportRegulatoryPdf",
        "savePolicyYaml",
        "yamlText",
        "loginOperator",
        "user",
        "pass",
        "enterReplayMode",
        "exitReplayMode",
        "toggleReplayPlay",
        "setReplaySpeed",
        "speed",
        "seekReplayProgress",
        "progress01",
        "stepReplayEvent",
        "delta",
        "jumpToFirstIncident",
        "managerAddr",
        "connected",
        "activeSeats",
        "totalIncidents",
        "trismBlocked",
        "trismUparPct",
        "slabRecords",
        "slabHead",
        "activeModelVersion",
        "statusBanner",
        "activeRoleLabel",
        "snapshotJson",
        "replayMode",
        "replayPlaying",
        "replayProgress",
        "replaySpeed",
        "replayCursorSeq",
        "replayTotalEvents",
        "replayTimeLabel",
        "replayEventLabel",
        "replayMarkersJson"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'managerAddrChanged'
        QtMocHelpers::SignalData<void()>(1, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'snapshotUpdated'
        QtMocHelpers::SignalData<void()>(3, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'telemetrySampled'
        QtMocHelpers::SignalData<void(int, double, double)>(4, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Int, 5 }, { QMetaType::Double, 6 }, { QMetaType::Double, 7 },
        }}),
        // Signal 'replayStateChanged'
        QtMocHelpers::SignalData<void()>(8, 2, QMC::AccessPublic, QMetaType::Void),
        // Slot 'onTelemetryTick'
        QtMocHelpers::SlotData<void()>(9, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onSlowPollTick'
        QtMocHelpers::SlotData<void()>(10, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onReplayTick'
        QtMocHelpers::SlotData<void()>(11, 2, QMC::AccessPrivate, QMetaType::Void),
        // Method 'pollManagerNow'
        QtMocHelpers::MethodData<void()>(12, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'sendCopilotPrompt'
        QtMocHelpers::MethodData<void(const QString &)>(13, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 14 },
        }}),
        // Method 'launchForgeFinetune'
        QtMocHelpers::MethodData<void(const QString &, int)>(15, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 16 }, { QMetaType::Int, 17 },
        }}),
        // Method 'exportForensicDossier'
        QtMocHelpers::MethodData<QString(const QString &)>(18, 2, QMC::AccessPublic, QMetaType::QString, {{
            { QMetaType::QString, 19 },
        }}),
        // Method 'exportRegulatoryPdf'
        QtMocHelpers::MethodData<QString(const QString &)>(20, 2, QMC::AccessPublic, QMetaType::QString, {{
            { QMetaType::QString, 19 },
        }}),
        // Method 'savePolicyYaml'
        QtMocHelpers::MethodData<QString(const QString &)>(21, 2, QMC::AccessPublic, QMetaType::QString, {{
            { QMetaType::QString, 22 },
        }}),
        // Method 'loginOperator'
        QtMocHelpers::MethodData<QString(const QString &, const QString &)>(23, 2, QMC::AccessPublic, QMetaType::QString, {{
            { QMetaType::QString, 24 }, { QMetaType::QString, 25 },
        }}),
        // Method 'enterReplayMode'
        QtMocHelpers::MethodData<void()>(26, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'exitReplayMode'
        QtMocHelpers::MethodData<void()>(27, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'toggleReplayPlay'
        QtMocHelpers::MethodData<void()>(28, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'setReplaySpeed'
        QtMocHelpers::MethodData<void(double)>(29, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Double, 30 },
        }}),
        // Method 'seekReplayProgress'
        QtMocHelpers::MethodData<void(double)>(31, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Double, 32 },
        }}),
        // Method 'stepReplayEvent'
        QtMocHelpers::MethodData<void(int)>(33, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::Int, 34 },
        }}),
        // Method 'jumpToFirstIncident'
        QtMocHelpers::MethodData<void()>(35, 2, QMC::AccessPublic, QMetaType::Void),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'managerAddr'
        QtMocHelpers::PropertyData<QString>(36, QMetaType::QString, QMC::DefaultPropertyFlags | QMC::Writable | QMC::StdCppSet, 0),
        // property 'connected'
        QtMocHelpers::PropertyData<bool>(37, QMetaType::Bool, QMC::DefaultPropertyFlags, 1),
        // property 'activeSeats'
        QtMocHelpers::PropertyData<int>(38, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalIncidents'
        QtMocHelpers::PropertyData<int>(39, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'trismBlocked'
        QtMocHelpers::PropertyData<int>(40, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'trismUparPct'
        QtMocHelpers::PropertyData<double>(41, QMetaType::Double, QMC::DefaultPropertyFlags, 1),
        // property 'slabRecords'
        QtMocHelpers::PropertyData<int>(42, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'slabHead'
        QtMocHelpers::PropertyData<QString>(43, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
        // property 'activeModelVersion'
        QtMocHelpers::PropertyData<QString>(44, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
        // property 'statusBanner'
        QtMocHelpers::PropertyData<QString>(45, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
        // property 'activeRoleLabel'
        QtMocHelpers::PropertyData<QString>(46, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
        // property 'snapshotJson'
        QtMocHelpers::PropertyData<QString>(47, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
        // property 'replayMode'
        QtMocHelpers::PropertyData<bool>(48, QMetaType::Bool, QMC::DefaultPropertyFlags, 3),
        // property 'replayPlaying'
        QtMocHelpers::PropertyData<bool>(49, QMetaType::Bool, QMC::DefaultPropertyFlags, 3),
        // property 'replayProgress'
        QtMocHelpers::PropertyData<double>(50, QMetaType::Double, QMC::DefaultPropertyFlags, 3),
        // property 'replaySpeed'
        QtMocHelpers::PropertyData<double>(51, QMetaType::Double, QMC::DefaultPropertyFlags, 3),
        // property 'replayCursorSeq'
        QtMocHelpers::PropertyData<int>(52, QMetaType::Int, QMC::DefaultPropertyFlags, 3),
        // property 'replayTotalEvents'
        QtMocHelpers::PropertyData<int>(53, QMetaType::Int, QMC::DefaultPropertyFlags, 3),
        // property 'replayTimeLabel'
        QtMocHelpers::PropertyData<QString>(54, QMetaType::QString, QMC::DefaultPropertyFlags, 3),
        // property 'replayEventLabel'
        QtMocHelpers::PropertyData<QString>(55, QMetaType::QString, QMC::DefaultPropertyFlags, 3),
        // property 'replayMarkersJson'
        QtMocHelpers::PropertyData<QString>(56, QMetaType::QString, QMC::DefaultPropertyFlags, 3),
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<StudioBackend, qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject sentinel_studio::StudioBackend::staticMetaObject = { {
    QMetaObject::SuperData::link<QObject::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.metaTypes,
    nullptr
} };

void sentinel_studio::StudioBackend::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<StudioBackend *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->managerAddrChanged(); break;
        case 1: _t->snapshotUpdated(); break;
        case 2: _t->telemetrySampled((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<double>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<double>>(_a[3]))); break;
        case 3: _t->replayStateChanged(); break;
        case 4: _t->onTelemetryTick(); break;
        case 5: _t->onSlowPollTick(); break;
        case 6: _t->onReplayTick(); break;
        case 7: _t->pollManagerNow(); break;
        case 8: _t->sendCopilotPrompt((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 9: _t->launchForgeFinetune((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 10: { QString _r = _t->exportForensicDossier((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<QString*>(_a[0]) = std::move(_r); }  break;
        case 11: { QString _r = _t->exportRegulatoryPdf((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<QString*>(_a[0]) = std::move(_r); }  break;
        case 12: { QString _r = _t->savePolicyYaml((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])));
            if (_a[0]) *reinterpret_cast<QString*>(_a[0]) = std::move(_r); }  break;
        case 13: { QString _r = _t->loginOperator((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])));
            if (_a[0]) *reinterpret_cast<QString*>(_a[0]) = std::move(_r); }  break;
        case 14: _t->enterReplayMode(); break;
        case 15: _t->exitReplayMode(); break;
        case 16: _t->toggleReplayPlay(); break;
        case 17: _t->setReplaySpeed((*reinterpret_cast<std::add_pointer_t<double>>(_a[1]))); break;
        case 18: _t->seekReplayProgress((*reinterpret_cast<std::add_pointer_t<double>>(_a[1]))); break;
        case 19: _t->stepReplayEvent((*reinterpret_cast<std::add_pointer_t<int>>(_a[1]))); break;
        case 20: _t->jumpToFirstIncident(); break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::managerAddrChanged, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::snapshotUpdated, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)(int , double , double )>(_a, &StudioBackend::telemetrySampled, 2))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::replayStateChanged, 3))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<QString*>(_v) = _t->managerAddr(); break;
        case 1: *reinterpret_cast<bool*>(_v) = _t->connected(); break;
        case 2: *reinterpret_cast<int*>(_v) = _t->activeSeats(); break;
        case 3: *reinterpret_cast<int*>(_v) = _t->totalIncidents(); break;
        case 4: *reinterpret_cast<int*>(_v) = _t->trismBlocked(); break;
        case 5: *reinterpret_cast<double*>(_v) = _t->trismUparPct(); break;
        case 6: *reinterpret_cast<int*>(_v) = _t->slabRecords(); break;
        case 7: *reinterpret_cast<QString*>(_v) = _t->slabHead(); break;
        case 8: *reinterpret_cast<QString*>(_v) = _t->activeModelVersion(); break;
        case 9: *reinterpret_cast<QString*>(_v) = _t->statusBanner(); break;
        case 10: *reinterpret_cast<QString*>(_v) = _t->activeRoleLabel(); break;
        case 11: *reinterpret_cast<QString*>(_v) = _t->snapshotJson(); break;
        case 12: *reinterpret_cast<bool*>(_v) = _t->replayMode(); break;
        case 13: *reinterpret_cast<bool*>(_v) = _t->replayPlaying(); break;
        case 14: *reinterpret_cast<double*>(_v) = _t->replayProgress(); break;
        case 15: *reinterpret_cast<double*>(_v) = _t->replaySpeed(); break;
        case 16: *reinterpret_cast<int*>(_v) = _t->replayCursorSeq(); break;
        case 17: *reinterpret_cast<int*>(_v) = _t->replayTotalEvents(); break;
        case 18: *reinterpret_cast<QString*>(_v) = _t->replayTimeLabel(); break;
        case 19: *reinterpret_cast<QString*>(_v) = _t->replayEventLabel(); break;
        case 20: *reinterpret_cast<QString*>(_v) = _t->replayMarkersJson(); break;
        default: break;
        }
    }
    if (_c == QMetaObject::WriteProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: _t->setManagerAddr(*reinterpret_cast<QString*>(_v)); break;
        default: break;
        }
    }
}

const QMetaObject *sentinel_studio::StudioBackend::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *sentinel_studio::StudioBackend::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.strings))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int sentinel_studio::StudioBackend::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 21)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 21;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 21)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 21;
    }
    if (_c == QMetaObject::ReadProperty || _c == QMetaObject::WriteProperty
            || _c == QMetaObject::ResetProperty || _c == QMetaObject::BindableProperty
            || _c == QMetaObject::RegisterPropertyMetaType) {
        qt_static_metacall(this, _c, _id, _a);
        _id -= 21;
    }
    return _id;
}

// SIGNAL 0
void sentinel_studio::StudioBackend::managerAddrChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 0, nullptr);
}

// SIGNAL 1
void sentinel_studio::StudioBackend::snapshotUpdated()
{
    QMetaObject::activate(this, &staticMetaObject, 1, nullptr);
}

// SIGNAL 2
void sentinel_studio::StudioBackend::telemetrySampled(int _t1, double _t2, double _t3)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 2, nullptr, _t1, _t2, _t3);
}

// SIGNAL 3
void sentinel_studio::StudioBackend::replayStateChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 3, nullptr);
}
QT_WARNING_POP
